import requests
import pytest

from dast.dast_form_probe import FormProbeError, detect_form_post_fields


class _Response:
    def __init__(self, html, *, status=200, url="http://localhost/Project-Taaza/new-login.php", content_type="text/html; charset=utf-8", location=None):
        self.status_code = status
        self.url = url
        self.headers = {"Content-Type": content_type}
        if location is not None:
            self.headers["Location"] = location
        self.encoding = "utf-8"
        self._html = html.encode("utf-8")

    def iter_content(self, chunk_size=1, decode_unicode=False):
        for index in range(0, len(self._html), chunk_size):
            yield self._html[index:index + chunk_size]

    def close(self):
        pass


def test_detects_conventional_php_login_form_and_submit_flag():
    html = """
    <form method="post" action="new-login.php">
      <input type="email" name="email">
      <input type="password" name="password">
      <input type="hidden" name="csrf_token" value="dynamic-value">
      <input type="submit" name="login" value="">
    </form>
    """
    result = detect_form_post_fields(
        "http://localhost/Project-Taaza/", "http://localhost/Project-Taaza/new-login.php",
        http_get=lambda *_args, **_kwargs: _Response(html),
    )
    assert result == {
        "login_url": "http://localhost/Project-Taaza/new-login.php",
        "username_field": "email", "password_field": "password",
        "csrf_field": "csrf_token", "extra_fields": "login=",
        "form_method": "POST", "form_count": 1,
    }


def test_detects_username_and_prefers_login_named_submit_button():
    html = """
    <form method="POST" action="/app/authenticate.php">
      <input name="identifier" type="text">
      <input name="password" type="password">
      <button name="cancel" type="submit">Cancel</button>
      <button name="sign_in" type="submit" value="yes">Sign in</button>
    </form>
    """
    result = detect_form_post_fields(
        "https://example.test/app", "https://example.test/app/login.php",
        http_get=lambda *_args, **_kwargs: _Response(html, url="https://example.test/app/login.php"),
    )
    assert result["login_url"] == "https://example.test/app/authenticate.php"
    assert result["username_field"] == "identifier"
    assert result["extra_fields"] == "sign_in=yes"


def test_refuses_dynamic_or_wrong_form_flow_instead_of_guessing():
    with pytest.raises(FormProbeError, match="(?i)không tìm thấy form HTML có ô password"):
        detect_form_post_fields(
            "http://example.test", "http://example.test/login",
            http_get=lambda *_args, **_kwargs: _Response("<div id='root'></div>", url="http://example.test/login"),
        )
    with pytest.raises(FormProbeError, match="cùng domain"):
        detect_form_post_fields(
            "http://example.test", "http://other.test/login",
            http_get=lambda *_args, **_kwargs: _Response(""),
        )


def test_network_error_is_not_exposed_to_user():
    def fail(*_args, **_kwargs):
        raise requests.ConnectionError("internal network detail")

    with pytest.raises(FormProbeError, match="Không thể mở trang đăng nhập"):
        detect_form_post_fields("http://example.test", "http://example.test/login", http_get=fail)


def test_rate_limited_login_page_reports_rate_limit_without_retrying():
    calls = []

    def rate_limited(url, **_kwargs):
        calls.append(url)
        return _Response("", status=429, url=url)

    login_url = "http://example.test/login"
    with pytest.raises(FormProbeError, match=r"giới hạn lượt truy cập \(HTTP 429\)") as error:
        detect_form_post_fields("http://example.test", login_url, http_get=rate_limited)

    assert error.value.kind == "http_status"
    assert calls == [login_url]


def test_refuses_external_redirect_before_fetching_it():
    calls = []

    def redirect(url, **_kwargs):
        calls.append(url)
        return _Response("", status=302, url=url, location="https://outside.test/login")

    with pytest.raises(FormProbeError, match="chuyển hướng ra ngoài"):
        detect_form_post_fields("http://example.test", "http://example.test/login", http_get=redirect)
    assert calls == ["http://example.test/login"]
