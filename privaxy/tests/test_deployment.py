"""Regression tests for the deployment checks, independent of listener timing."""

import unittest
from unittest.mock import Mock, patch

from check_deployment import check_web
from deployment import TIMEOUT


def response(status):
    reply = Mock(status=status)
    reply.read.return_value = b""
    return reply


@patch("check_deployment.HTTPConnection")
class WebReadinessTests(unittest.TestCase):
    def test_reconnects_after_delayed_bind_and_dropped_pac_request(self, connect):
        refused, dropped, ready = Mock(), Mock(), Mock()
        refused.request.side_effect = ConnectionRefusedError
        dropped.getresponse.side_effect = [response(200), ConnectionResetError]
        ready.getresponse.side_effect = [response(200), response(404)]
        connect.side_effect = [refused, dropped, ready]

        check_web(8200, True)

        for connection in (refused, dropped, ready):
            connection.close.assert_called_once()
        ready.request.assert_called_with("GET", "/proxy.pac")

    def test_does_not_retry_bad_http_responses(self, connect):
        connect.return_value.getresponse.side_effect = [response(503)]
        with self.assertRaisesRegex(RuntimeError, "missing web frontend"):
            check_web(8200, True)
        connect.return_value.getresponse.side_effect = [response(200), response(200)]
        with self.assertRaisesRegex(RuntimeError, "disabled PAC was accessible"):
            check_web(8200, True)
        self.assertEqual(connect.call_count, 2)

    def test_abandons_unavailable_listener_at_deadline(self, connect):
        connect.return_value.request.side_effect = ConnectionRefusedError
        with patch("deployment.monotonic", side_effect=[0, TIMEOUT + 1]):
            with self.assertRaisesRegex(TimeoutError, "web listener"):
                check_web(8200, True)


if __name__ == "__main__":
    unittest.main()
