import hashlib
import hmac
import json

from dast.passive_receipt import add_passive_observer, read_passive_observer


def test_passive_receipt_matches_only_exact_url_without_query_or_secrets(tmp_path):
    plan_path = tmp_path / "automation-plan.json"
    plan_path.write_text(json.dumps({"jobs": [{"type": "spider"}]}), encoding="utf-8")
    key = add_passive_observer(str(plan_path), str(tmp_path))
    plan = json.loads(plan_path.read_text(encoding="utf-8"))
    assert plan["jobs"][0]["parameters"]["type"] == "passive"
    assert key not in json.dumps(plan)
    digest = hmac.new(key.encode("ascii"), b"http://example.test/orders/1", hashlib.sha256).hexdigest()
    (tmp_path / "passive-receipt.txt").write_text(digest + "\nnot-a-digest\n", encoding="ascii")
    discovery = {"urls": ["http://example.test/orders/1?token=private",
                           "http://example.test/orders/2", "http://user:password@example.test/"]}
    receipt = read_passive_observer(str(tmp_path), key, discovery)
    assert receipt == {"source": "zap_passive_script_callback", "url_indexes": [0]}
    assert "private" not in json.dumps(receipt) and "password" not in json.dumps(receipt)


def test_passive_receipt_missing_or_oversized_is_unknown(tmp_path):
    assert read_passive_observer(str(tmp_path), "key", {"urls": []}) is None
    (tmp_path / "passive-receipt.txt").write_text("a" * 64 + "\n", encoding="ascii")
    assert read_passive_observer(str(tmp_path), "key", {"urls": []}, max_bytes=4) is None


def test_passive_receipt_reads_large_files_without_losing_later_urls(tmp_path):
    digest = hmac.new(b"key", b"http://example.test/last", hashlib.sha256).hexdigest()
    path = tmp_path / "passive-receipt.txt"
    with path.open("w", encoding="ascii") as stream:
        stream.write(("a" * 64 + "\n") * 162000)
        stream.write(digest + "\n")
    assert path.stat().st_size > 10 * 1024 * 1024
    assert read_passive_observer(str(tmp_path), "key", {"urls": ["http://example.test/last"]}) == {
        "source": "zap_passive_script_callback", "url_indexes": [0]}
