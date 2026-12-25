# واجهة التطبيقات (v0.16)

فيه طريقتين تبني بيهم فوق EYabT:

1. **Rust:** مكتبة `eyabt-sdk` — ابدأ بـ `Eyabt::new(NodeClient::connect...)` ونادي `poll()` باستمرار.
2. **أي لغة:** شغّل `eyabt-cli api` وابعتله سطر JSON لكل أمر. مفيش أي بورت بيتفتح. فيه مكتبة Python جاهزة: `bindings/python/eyabt.py`.

لسه مفيش C ABI (قانون المشروع بيمنع `unsafe`، وده محتاج قرار منك).

## الأوامر
```
eyabt-cli api --identity-file me.key --connect 127.0.0.1:7001 [--bridge ID]
```
كل أمر: `{"cmd": "...", "ref": أي حاجة, ...}` والرد: `{"ok": true|false, "ref": ...}`.

| cmd | الحقول |
|---|---|
| send | to, text |
| send_file | to, path |
| accept_file / reject_file | from, id, (dir) |
| stream_open | to, name |
| stream_accept | from, id |
| stream_write | to, id, text أو hex |
| stream_close | peer, id |
| subscribe / unsubscribe | to, topic |
| publish | topic, text أو hex |
| register_service / unregister_service | name |
| discover | to (اختياري؛ من غيره بيسأل كل اللي ورا نفس الجسر) |
| request | to, service, text أو hex |
| respond | to, id, status, text أو hex |
| gateway_on | users[], hosts[], (minutes, total_mb) |
| gateway_off / status | — |
| fetch | gateway, url |

## الأحداث
`ready, message, delivered, file_offered, file_received, file_sent, file_failed, stream_offered,
stream_opened, stream_data, stream_closed, subscribed, published, services, request, response,
request_failed, gateway_used`

## الحدود
- ملف: 100MB افتراضيًا. السرعة محددة بحوالي 1.5MB/ثانية علشان حدود الجسر.
- طلب خدمة: 32KB. رد: 4MB.
- البث والملفات والخدمات محتاجين الطرفين online (مش بيتخزنوا زي الرسائل).
- البث live: الحزمة اللي تضيع مش بتتعاد.
