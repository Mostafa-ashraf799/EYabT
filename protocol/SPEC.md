# EYabT Wire Protocol — Frame v1 (مسودة)

كل الأرقام **Big-Endian**. الـ header ثابت الطول **106 بايت**، وبعده الـ payload مباشرة.

| Offset | الطول | الحقل | الوصف |
|---|---|---|---|
| 0 | 1 | `version` | رقم الإصدار (حاليًا `1`). أي قيمة تانية تترفض. |
| 1 | 1 | `payload_type` | 1=Message, 2=File, 3=Stream, 4=ServiceRequest, 5=Control. غير ذلك يترفض. |
| 2 | 2 | `flags` | أعلام (تحت). أي bit غير معروف يترفض. |
| 4 | 1 | `hop_limit` | القفزات المتبقية. الوسيط بيرفض 0 وبينقص 1 عند التمرير. |
| 5 | 1 | `dest_kind` | 0=Node, 1=Broadcast. غير ذلك يترفض. |
| 6 | 16 | `packet_id` | معرّف فريد لمنع التكرار. |
| 22 | 32 | `source_id` | Node ID للمصدر. |
| 54 | 32 | `destination_id` | Node ID للوجهة. لو Broadcast لازم كله أصفار. |
| 86 | 8 | `created_at` | وقت الإنشاء (ثواني Unix). |
| 94 | 8 | `expires_at` | وقت الانتهاء. لازم `>= created_at`. |
| 102 | 4 | `payload_len` | طول الـ payload (حد أقصى 1 MiB). |
| 106 | n | `payload` | المحتوى (مشفر طرفي من المرحلة 3). |

## الأعلام (`flags`)

| Bit | الاسم | المعنى |
|---|---|---|
| 0 | `ACK_REQUESTED` | المرسل عايز تأكيد استلام. |
| 1 | `NO_BRIDGE` | **الإطار محلي فقط**: الجسور ما تعديهوش عبر الإنترنت. |
| 2 | `STORE_AND_FORWARD` | مسموح تخزينه مؤقتًا لحد ما المسار يرجع. |

## قواعد

1. **رفض آمن:** إصدار، نوع، علم، أو نوع وجهة مجهول = ترفض الحزمة كلها (ما تتفسرش غلط).
2. **أي bytes زيادة بعد الـ payload** = حزمة مرفوضة.
3. الوسيط (relay/bridge) بيقرا الـ header بس وبيعدّل `hop_limit` في مكانه، ومايفكش الـ payload.
4. تغيير أي حاجة في الجدول ده = رفع الإصدار + تسجيل في `docs/CHANGELOG-PROTOCOL.md` + تحديث `protocol/vectors/`.

## Test vectors

الملفات في `protocol/vectors/` مولدة بـ `gen_vectors.py` (تنفيذ مستقل بـ Python)، وبيتأكد منها اختبار Rust. أي تنفيذ بلغة تانية لازم يطابقها بايت ببايت.

## Secure link v2 (تشفير الوصلة)

**Hybrid (v2):** رسالة 1 payload = ML-KEM-768 encapsulation key (1184 بايت)، رسالة 2 payload = ciphertext (1088 بايت)، رسالة 3 فاضية. السر المشترك بيتحط PSK رقم 3 (`psk3`). أي payload تاني = فشل. أقل MTU للوصلة 1300.

طبقة **تحت** الـ Frame (الـ Frame نفسه ما اتغيرش). بتتحط فوق أي `Transport` **مرتب وموثوق** (زي TCP)، وبتخليه مشفّر ومتوثّق من الطرفين.

**Handshake:** `Noise_XXpsk3_25519_ChaChaPoly_BLAKE2s` (مكتبة `snow`). كل وصلة ليها مفتاح Noise ثابت جديد (مش مرتبط بهوية العقدة). الـ initiator هو اللي بيتصل، والـ responder هو اللي بيستقبل.

**إثبات الهوية:** بعد الـ handshake كل طرف يبعت سجل مشفّر:

| Offset | Size | Field |
|---|---|---|
| 0 | 1 | `0x01` (AUTH) |
| 1 | 32 | Ed25519 public key |
| 33 | 64 | signature |

التوقيع على: `"eyabt-link-auth-v1" || handshake_hash || role` (`role`: 0 = initiator, 1 = responder). ده بيربط الهوية بالجلسة دي بالذات (replay من جلسة تانية مرفوض) وبيمنع الـ reflection. الـ NodeId = `SHA-256("eyabt-node-id-v1" || public_key)`.

**سجلات البيانات** (بعد الـ AUTH): المحتوى قبل التشفير `0x02 || last_flag(0/1) || chunk`. الـ Frame بيتقطّع لأجزاء (الحد الأقصى لرسالة Noise هو 65535 بايت) ويتجمّع عند المستقبل.

**قواعد (أي مخالفة = إغلاق الوصلة كلها، مفيش تعافي جزئي):**
1. بيانات قبل AUTH، AUTH مكرر، نوع سجل مجهول، أو `last_flag` غير 0/1 = مخالفة.
2. الـ Frame المجمّع أكبر من الحد (2 MiB) أو مليان قبل الـ AUTH = رفض.
3. فشل فك التشفير أو توقيع غلط أو مفتاح صفري = رفض، ومفيش أي حاجة بتتسلّم للطبقة اللي فوق.
4. الـ handshake له مهلة 10 ثواني (من ساعة مُحقنة).
5. إعادة المفاتيح (rekey) كل `rekey_interval` سجل (افتراضي 2^20)؛ لازم الطرفين يتفقوا على نفس القيمة.
6. `PeerPolicy::Only(NodeId)` = ارفض أي هوية تانية بعد التحقق.

**حدود معروفة:** الوسيط (الجسر) لسه بيشوف الـ header. مفيش تشفير end-to-end ولا توقيع لكل Frame.

## End-to-end layer v3 (توقيع + جلسات hybrid: X25519 + ML-KEM-768)

بتحمي المسار كله، مش وصلة واحدة. **v2 بتشيل التشفير الثابت (mode 1) خالص**، كل رسالة unicast بتتشفّر جوه جلسة.

### Envelope (payload لـ Frame من نوع `Message`)

| Offset | Size | Field |
|---|---|---|
| 0 | 1 | version (=1) |
| 1 | 1 | mode: 0 موقّع فقط (broadcast)، 2 جلسة (unicast)، 3 بريد offline (unicast) |
| 2 | 32 | Ed25519 public key للمرسل |
| 34 | 32 | aux |
| 66 | 64 | signature |
| 130 | n | body (نص مفتوح في mode 0، أو ciphertext + tag 16 بايت في mode 2) |

`aux`: أصفار في mode 0. في mode 3: `prekey_id(8) || أصفار(24)`. في mode 2: `session_id(16) || counter(8, big-endian) || أصفار(8)`، والأصفار إجبارية (غيرها = رفض).

**التوقيع** على `"eyabt-e2e-sig-v1" || canonical_header || mode || aux || body`. الـ `canonical_header` هو الـ header المشفّر بالـ codec بعد تصفير `hop_limit` وبـ `payload_len = 0`. ولازم `SHA-256("eyabt-node-id-v1" || sender_key) == header.source`.

### Hello (Control frame، unicast)

`kind(1) || announcement(129) || eph(32) || echo(32) || signature(64) || pq`

- `pq`: في الطلب = ML-KEM-768 encapsulation key (**1184 بايت**، يعني الطلب 1442 بايت). في الرد = ML-KEM-768 ciphertext (**1088 بايت**، يعني الرد 1346 بايت). أي طول تاني = رفض. مفتاح مش سليم التشفير = رفض بعد التحقق من التوقيع.

- `kind`: 1 طلب، 2 رد. `eph`: مفتاح X25519 مؤقت (مرفوض لو كله أصفار). `echo`: في الرد = الـ `eph` اللي بيرد عليه، وفي الطلب أصفار إجباري.
- `announcement` = `version(1) || ed25519_pub(32) || x25519_pub(32) || signature(64)`، التوقيع على `"eyabt-e2e-keybind-v1" || ed_pub || x_pub`. لازم يطابق `header.source`.
- `signature` على `"eyabt-e2e-hello-v1" || canonical_header || kind || eph || echo || pq` (يعني مربوطة بالـ header: packet_id والتوقيت والمصدر والوجهة).
- X25519 الثابت للعقدة مشتق من الهوية: `SHA-256("eyabt-derive-key-v1" || len(ctx) || ctx || seed)`، ctx = `"e2e-x25519-v1"`.

### تأسيس الجلسة (3DH)

الـ initiator (مرسل الطلب) I، الـ responder R. كل واحد بيعمل `eph` جديد. المفاتيح الثابتة `s`. القيم:
`dh1 = X25519(e_I, e_R)`، `dh2 = X25519(e_I, s_R)`، `dh3 = X25519(s_I, e_R)`. أي ناتج غير مساهم (low-order) = رفض.

الـ responder بيعمل `(ct, ss) = ML-KEM-768.Encaps(ek_I)` والـ initiator بيعمل `ss = Decaps(dk_I, ct)`. `okm(80) = HKDF-SHA256(salt = id_I || id_R, ikm = dh1 || dh2 || dh3 || ss, info = "eyabt-e2e-root-v1" || e_I || e_R || SHA-256("eyabt-e2e-kem-binding-v1" || ek_I || ct))`. يعني لازم المهاجم يكسر X25519 **و** ML-KEM مع بعض → `session_id = okm[0..16]`، `ck_I→R = okm[16..48]`، `ck_R→I = okm[48..80]`.

الـ responder بيبني الجلسة أول ما يستقبل الطلب (ويرد). الـ initiator بيكمّلها لما يوصله رد بـ `echo` بيطابق عرضه المعلّق (60 ثانية، ويتعاد استخدامه في إعادة المحاولة). طلب مكرر بنفس `eph` بياخد نفس الرد من غير جلسة زيادة.

### Ratchet

لكل اتجاه سلسلة: `(next_ck, message_key) = HKDF-SHA256(salt = none, ikm = ck, info = "eyabt-e2e-chain-v1")` (64 بايت). كل رسالة بتستخدم مفتاح العداد الحالي والسلسلة بتتقدم وبتمسح القديم (zeroize). الـ AEAD = ChaCha20-Poly1305 بـ nonce صفري (مفتاح لكل رسالة) و `AAD = canonical_header || sender_key || aux`.

المستقبل: عداد أقل من المتوقع يتقبّل بس لو مفتاحه محفوظ (رسالة اتأخرت) ويتمسح بعد الاستخدام، وإلا `Replay`. عداد قدّام بأكتر من 256 = رفض. **الحالة بتتغير بعد نجاح التحقق من الرسالة بس.**

### إدارة الجلسات

- جلسة جديدة بعد 600 ثانية أو 1000 رسالة (بتتعمل أثناء الإرسال، والرسالة الحالية بتخرج على القديمة).
- الجلسة بتتمسح بعد ساعة. 4 جلسات كحد أقصى لكل نظير، و1024 إجمالًا (الأقدم يتشال الأول).
- ترتيب فحص المستقبل: الطول والنسخة والـ mode مقابل الوجهة والأصفار المحجوزة → hash المفتاح = source → التوقيع → الصلاحية (`expires_at`، و`created_at` مش أكتر من 300 ثانية في المستقبل) → تكرار `packet_id` → الجلسة (ولازم تتبع نفس المرسل) → العداد → فك التشفير. الـ `packet_id` بيتسجل **بعد** النجاح بس.

### قبول الجسور (`FrameAdmission`)

الجسر بيتحقق ستاتيكيًا (`verify_envelope` / `admit`) من كل إطار **قبل** الـ dedup وقبل تعلّم أي مسار. `Message`: توقيع سليم. `Control`: Hello كامل بتوقيع سليم. أي نوع تاني = رفض (fail closed). في ميزانية تحقق منفصلة (`verify_burst` / `verify_per_sec`).

### حدود معروفة

الـ ratchet أحادي الاتجاه داخل الجلسة: مفتاح سلسلة حالي مسروق بيكشف الرسايل لحد الجلسة الجاية (تجديد كل 10 دقايق)، ومفيش DH ratchet كامل. التواقيع (Ed25519) مش post-quantum. الـ header (المصدر والوجهة والتوقيت والحجم) ظاهر للجسور.

## البريد الـ offline (mode 3) و store-and-forward (v0.11)

### Prekey bundle (1328 بايت)
`id(8) || x25519(32) || ml-kem-768 ek(1184) || valid_until(8) || ed25519_pub(32) || signature(64)`

- `id = SHA-256(x25519 || ek)[0..8]`. التوقيع على `"eyabt-prekey-v1" || كل ما قبله`.
- الصلاحية 7 أيام، ومفتاح جديد كل يوم، والسري المنتهي بيتمسح.
- بيتبعت بعد تأسيس الجلسة، جوه رسالة mode 2 نصها `"\0EYPK1" || bundle`، ولازم صاحبه هو مرسل الرسالة.

### Mail body
`eph(32) || ml-kem ct(1088) || ciphertext + tag(16)`

`key = HKDF-SHA256(salt = id_sender || id_recipient, ikm = X25519(eph, prekey) || ss, info = "eyabt-e2e-mail-v1" || eph || prekey_id || SHA-256(ct))`، و ChaCha20-Poly1305 بـ nonce صفري (مفتاح لمرة واحدة) و AAD زي mode 2. التوقيع زي باقي الـ modes.

- `flags` فيها `STORE_AND_FORWARD`، وأقصى عمر 7 أيام.
- المستقبل بيسجّل `packet_id` على القرص **قبل** ما يسلّم الرسالة. ذاكرة التكرار المليانة = رفض.

### تخزين الجسر
بيخزّن بس frames unicast متحقق منها وعليها `STORE_AND_FORWARD`، في ذاكرة محدودة (1000 frame / 8 MiB / 64 للمستلم / 128 للمرسل). المليان بيرفض الجديد ومبيمسحش القديم.

### Check-in
`Message` من العقدة لجسرها: `destination = broadcast`، `flags = NO_BRIDGE | STORE_AND_FORWARD`، mode 0 وبدون نص. لازم يكون من رابط محلي، موقّع، وعمره أقل من 60 ثانية، ومش متكرر. الجسر يسلّم البريد المستني للمصدر ويمسحه.

## معرّف الرسالة وإشعار الاستلام (v0.12)

جوه النص المشفّر (mode 2 أو 3):
- رسالة: `"\0EYTX1" || message_id(16) || UTF-8`
- إشعار: `"\0EYRC1" || message_id(16)`

- الإشعار بيتقبل بس من العقدة اللي الرسالة اتبعتتلها.
- رسالة على جلسة من غير إشعار خلال 4 ثواني بتتعاد مرة واحدة كبريد بنفس `message_id`، والمستلم بيعرضها مرة واحدة (وبيأكد النسخ المكررة).
- الإشعار بيرجع بنفس طريقة وصول الرسالة: جلسة أو بريد.
- ملف الحالة بقى version 2، وبيقرا version 1.

### ملف صندوق الجسر (محلي، مش على الشبكة)
`"EYMB1" || count(u32) || { tunnel_due(u8) || len(u32) || frame }*`. عند التحميل كل frame بيتحقق منه من جديد، والملف التالف مبيتحمّلش منه حاجة.

## اكتشاف الجسر على الشبكة المحلية (UDP 7401، v0.13)
- سؤال (broadcast): `"EYLD1" || 1 || nonce(16) || أصفار` بطول 160 بايت بالظبط.
- رد: `"EYLD1" || 2 || nonce(16) || tcp_port(u16) || ed25519_pub(32) || signature(64)` (120 بايت). التوقيع على `"eyabt-lan-v1" || كل ما قبله`.
- العنوان = IP مصدر الرد + `tcp_port`. بحد أقصى 20 رد في الثانية.
- الجسر بيرد بس لو `--discoverable`.

## وصلة العقدة بالجسر (v0.15)
نفس secure link بتاع النفق على TCP: العقدة initiator والجسر responder. الجسر بيقبل check-in بس لو `source` = هوية الوصلة.

## Application messages (v0.16)

Plaintext of a session-encrypted `Message`: `\0EYAP1` + one kind byte + fields
(big-endian; names are `u8 length` + UTF-8; trailing data runs to the end).
Only kind 14 (Query) is accepted from a signed broadcast.

1 FileOffer(id16,size u64,sha256,name) · 2 FileAccept(id) · 3 FileAck(id,received u64) ·
4 FileChunk(id,offset u64,data) · 5 FileDone(id,ok u8) · 6 FileCancel(id) ·
7 StreamOpen(id,name) · 8 StreamAccept(id) · 9 StreamData(id,seq u32,data) · 10 StreamClose(id) ·
11 Subscribe(topic) · 12 Unsubscribe(topic) · 13 Publish(topic,data) · 14 Query ·
15 Services(count u8,names) · 16 Request(id,service,body) ·
17 Response(id,status u16,total u32,offset u32,data)

## Serial link (v0.16)

`"EYS1"` + `u32` length + frame; length 0 = drop the link and start again.
The secure link runs on top, as over TCP.

## Rendezvous protocol v1 (UDP، منفصل عن Frame)

كل datagram: `"EYNR" || version=1 || type || nonce(8)` وبعدها الجسم. big-endian. الأطوال ثابتة، وأي طول تاني = تجاهل.

| type | الاتجاه | الجسم | الطول الكلي |
|---|---|---|---|
| 1 HELLO | عميل → سيرفر | أصفار | 256 |
| 2 COOKIE | سيرفر → عميل | cookie(24) = window(8) \|\| HMAC-SHA256[..16] | 38 |
| 3 REGISTER | عميل → سيرفر | cookie(24) \|\| public_key(32) \|\| want(32) \|\| signature(64) \|\| أصفار | 256 |
| 4 WAIT | سيرفر → عميل | addr(19) | 33 |
| 5 PEER | سيرفر → الطرفين | your_addr(19) \|\| peer_addr(19) \|\| peer_id(32) \|\| token(16) | 100 |
| 6 PROBE | جسر → جسر | token(16) | 30 |
| 7 PROBE_ACK | جسر → جسر | token(16) | 30 |
| 8 REPORT | عميل → سيرفر | cookie(24) \|\| public_key(32) \|\| want(32) \|\| direct_ok(1) \|\| signature(64) \|\| أصفار | 256 |
| 9 ROUTE | سيرفر → الطرفين | route(1): 1 مباشر، 2 relay، 3 مفيش طريق | 15 |

- `addr` = `family(4|6) || ip(16, IPv4 متكمّل بأصفار) || port(2)`.
- التوقيع على `"eyabt-rendezvous-register-v1" || nonce || cookie || public_key || want`.
- `window = unix_time / 60`، والسيرفر بيقبل النافذة الحالية واللي قبلها.
- PEER بيتبعت بس لما الطرفين يطلبوا بعض.
- توقيع REPORT على `"eyabt-rendezvous-report-v1" || nonce || cookie || public_key || want || direct_ok`.
- `token = HMAC-SHA256(server_secret, "eyabt-rendezvous-match-v1" || (id || nonce) للطرفين مرتبين)[..16]`.
- في وضع relay: أي datagram مش رسالة rendezvous وجاي من عنوان طرف في زوج متفق عليه بيتنقل للطرف التاني زي ما هو.
