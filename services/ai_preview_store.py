"""Short-lived in-process AI approvals; snapshots never leave the server."""

import copy
import json
import secrets
import threading
import time


class PreviewStore:
    def __init__(self, ttl=600, capacity=256, clock=time.monotonic):
        self.ttl = ttl
        self.capacity = capacity
        self.clock = clock
        self._entries = {}
        self._lock = threading.Lock()
        self._timer = None

    def _schedule(self):
        if self._timer is not None or not self._entries:
            return
        delay = max(0.01, min(item[0] for item in self._entries.values()) - self.clock())
        self._timer = threading.Timer(delay, self._expire)
        self._timer.daemon = True
        self._timer.start()

    def _expire(self):
        with self._lock:
            self._timer = None
            self._prune(self.clock())
            self._schedule()

    def _prune(self, now):
        for key in [key for key, (expiry, _) in self._entries.items() if expiry <= now]:
            del self._entries[key]

    def create(self, snapshot):
        if len(json.dumps(snapshot, ensure_ascii=False).encode('utf-8')) > 100_000:
            raise RuntimeError('Bản xem trước quá lớn.')
        with self._lock:
            now = self.clock()
            self._prune(now)
            if len(self._entries) >= self.capacity:
                raise RuntimeError('Số bản xem trước đang chờ đã đầy. Hãy thử lại sau.')
            token = secrets.token_urlsafe(32)
            data = copy.deepcopy(snapshot)
            data['group'] = secrets.token_urlsafe(24)
            self._entries[token] = (now + self.ttl, data)
            self._schedule()
            return token

    def issue_final(self, draft_token, snapshot, *, user_id, project_id):
        if len(json.dumps(snapshot, ensure_ascii=False).encode('utf-8')) > 100_000:
            return None
        with self._lock:
            self._prune(self.clock())
            draft = self._entries.get(draft_token)
            if (not draft or draft[1].get('final') or draft[1].get('user_id') != user_id
                    or draft[1].get('project_id') != project_id):
                return None
            group = draft[1]['group']
            for key in [key for key, (_, value) in self._entries.items()
                        if value.get('group') == group and value.get('final')]:
                del self._entries[key]
            if len(self._entries) >= self.capacity:
                return None
            token = secrets.token_urlsafe(32)
            data = copy.deepcopy(snapshot)
            data['group'] = group
            self._entries[token] = (draft[0], data)
            return token

    def read(self, token, *, user_id, project_id, action=None, final=None, consume=False):
        with self._lock:
            self._prune(self.clock())
            item = self._entries.get(token) if isinstance(token, str) else None
            if not item:
                return None
            value = item[1]
            if (value.get('user_id') != user_id or value.get('project_id') != project_id
                    or (action is not None and value.get('action') != action)
                    or (final is not None and value.get('final') != final)):
                return None
            if consume:
                group = value.get('group')
                for key in [key for key, (_, entry) in self._entries.items() if entry.get('group') == group]:
                    del self._entries[key]
            return copy.deepcopy(value)

    def cancel(self, token, *, user_id, project_id):
        with self._lock:
            self._prune(self.clock())
            item = self._entries.get(token) if isinstance(token, str) else None
            if not item or item[1].get('user_id') != user_id or item[1].get('project_id') != project_id:
                return False
            group = item[1].get('group')
            for key in [key for key, (_, value) in self._entries.items() if value.get('group') == group]:
                del self._entries[key]
            return True


preview_store = PreviewStore()
ai_policy_lock = threading.RLock()
