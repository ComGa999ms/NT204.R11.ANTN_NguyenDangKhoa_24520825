# BT2: Decoder, Preprocessor & Flow/Connection Tracker

Thư mục này chứa kết quả mẫu cho các test case của Bài tập 2. Tên folder
`t01`-`t14` phản ánh thứ tự triển khai/kiểm thử của project; bảng dưới đây
đối chiếu chúng với đúng số hiệu T01-T14 trong đề bài.

| Đề bài | Nội dung | Test tự động | Kết quả mẫu |
|---|---|---|---|
| T01 | HTTP URL/percent/form decode | `tests/test_t01_http_url_decode.py` | `t01-http-url-decode/` |
| T02 | HTML entity decode | `tests/test_t02_html_entity_decode.py` | `t02-html-entity-decode/` |
| T03 | SMTP Base64/Quoted-Printable MIME | `tests/test_t03_smtp_mime_decode.py` | `t03-smtp-mime-decode/` |
| T04 | Invalid UTF-8 bytes | `tests/test_t04_invalid_character_decode.py` | `t04-invalid-character-decode/` |
| T05 | Preprocessor normalization | `tests/test_t05_preprocessor_normalization.py` | `t05-preprocessor-normalization/` |
| T06 | Missing optional fields | `tests/test_t06_preprocessor_missing_fields.py` | `t06-preprocessor-missing-fields/` |
| T07 | TCP handshake -> ESTABLISHED | `tests/test_t08_tcp_connection_states.py::test_t08_tcp_handshake_reaches_established_state` | `t08-tcp-connection-states/` |
| T08 | Bidirectional flow cùng `flow_id` | `tests/test_t07_flow_bidirectional_id.py` | `t07-flow-bidirectional-id/` |
| T09 | TCP FIN/RST -> CLOSING/CLOSED/RESET | `tests/test_t08_tcp_connection_states.py::test_t08_tcp_fin_and_rst_are_tracked` | `t08-tcp-connection-states/` |
| T10 | UDP query/response cùng flow | `tests/test_t09_udp_flow_tracking.py` | `t09-udp-flow-tracking/` |
| T11 | Nhiều flow đồng thời không gộp nhầm | `tests/test_t11_concurrent_flows.py` | `t12-pipeline-flow-metadata/` |
| T12 | Idle timeout, export và xóa active flow | `tests/test_t11_flow_timeout_export.py` | `t11-flow-timeout-export/` |
| T13 | Thống kê packet/byte/flag/duration | `tests/test_t10_flow_statistics.py` | `t10-flow-statistics/` |
| T14 | Malformed event không crash | `tests/test_t13_flow_error_handling.py`, `tests/test_t14_preprocessor_error_policy.py` | `t13-flow-error-handling/`, `t14-preprocessor-error-policy/` |

Chạy toàn bộ:

```powershell
python -m pytest -q
```

Các trường flow hiện có thêm alias theo yêu cầu thống kê:
`application_protocol`, `start_time`, `last_seen`, `duration`,
`forward`/`backward`, `tcp_flag_counts`, `tcp_counts` và `state`.
