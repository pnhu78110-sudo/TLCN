"""Read HAR entries incrementally without loading the entire archive."""

import json


class _JsonStream:
    def __init__(self, stream, chunk_size=1024 * 1024):
        self.stream, self.chunk_size = stream, chunk_size
        self.buffer, self.pos, self.eof = "", 0, False
        self.decoder = json.JSONDecoder()

    def _fill(self):
        if self.pos:
            self.buffer, self.pos = self.buffer[self.pos:], 0
        chunk = self.stream.read(self.chunk_size)
        if not chunk:
            self.eof = True
        self.buffer += chunk

    def peek(self):
        while True:
            while self.pos < len(self.buffer) and self.buffer[self.pos].isspace():
                self.pos += 1
            if self.pos < len(self.buffer):
                return self.buffer[self.pos]
            if self.eof:
                return None
            self._fill()

    def expect(self, character):
        if self.peek() != character:
            raise ValueError("Invalid HAR JSON structure")
        self.pos += 1

    def value(self):
        if self.peek() is None:
            raise ValueError("Incomplete HAR JSON")
        while True:
            try:
                value, end = self.decoder.raw_decode(self.buffer, self.pos)
                if end == len(self.buffer) and not self.eof:
                    self._fill()
                    continue
                self.pos = end
                return value
            except json.JSONDecodeError as error:
                if self.eof:
                    raise ValueError("Invalid HAR JSON") from error
                self._fill()


def iter_har_entries(path):
    """Yield only log.entries, validating the surrounding JSON structure."""
    with open(path, encoding="utf-8-sig") as stream:
        reader = _JsonStream(stream)
        found_log = found_entries = False

        def object_items():
            reader.expect("{")
            if reader.peek() == "}":
                reader.expect("}")
                return
            while True:
                key = reader.value()
                if not isinstance(key, str):
                    raise ValueError("Invalid HAR object key")
                reader.expect(":")
                yield key
                if reader.peek() == "}":
                    reader.expect("}")
                    break
                reader.expect(",")

        for root_key in object_items():
            if root_key != "log":
                reader.value()
                continue
            if found_log:
                raise ValueError("Duplicate HAR log")
            found_log = True
            for log_key in object_items():
                if log_key != "entries":
                    reader.value()
                    continue
                if found_entries:
                    raise ValueError("Duplicate HAR entries")
                found_entries = True
                reader.expect("[")
                if reader.peek() != "]":
                    while True:
                        yield reader.value()
                        if reader.peek() == "]":
                            break
                        reader.expect(",")
                reader.expect("]")
        if not found_log or not found_entries or reader.peek() is not None:
            raise ValueError("Incomplete HAR")
