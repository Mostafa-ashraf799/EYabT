# EYabT

شبكة اتصال موزعة مستقلة عن نظام التشغيل: تشتغل محليًا من غير إنترنت، وتقدر توصّل جزر الشبكة البعيدة ببعض عبر جسور (Bridges) فوق الإنترنت.

> الحالة: بداية المرحلة 0/1 (مواصفة الحزم + القلب). مفيش تشفير جلسات لسه (المرحلة 3).

## الملفات المرجعية

- `RULES.md` — القواعد (المرجع الأول)
- `STRUCTURE.md` — هيكل الملفات والمراحل
- `LICENSING.md` — الرخصة
- `protocol/SPEC.md` — مواصفة الحزمة (Wire Format v1)
- `docs/adr/0001-bridge.md` — تصميم الجسر بين الشبكات البعيدة

## الـ crates الحالية

| crate | الدور |
|---|---|
| `eyabt-proto` | تنسيق الحزمة (Frame) والـ codec، بدون أي اعتماد على نظام أو نقل |
| `eyabt-core` | هوية العقدة، dedup، جدول المسارات، حارس التمرير (hop/expiry/duplicate) |
| `eyabt-transport` | واجهة `Transport` الموحدة + `MemoryLink` للاختبار |
| `eyabt-bridge` | الجسر: يوصّل جزيرتين عبر نفق Transport |
| `eyabt-secure` | **تشفير الوصلة**: Noise XX + إثبات هوية Ed25519 فوق أي `Transport` |
| `eyabt-e2e` | **توقيع كل حزمة + تشفير end-to-end بـ forward secrecy** (جلسات 3DH + ratchet + ChaCha20-Poly1305)، وقاعدة قبول للجسور |
| `eyabt-transport-tcp` | وصلة TCP حقيقية (frames بطول مسبق، thread قراءة، backpressure) |
| `eyabt-nat` / `eyabt-transport-quic` | rendezvous و relay ونفق QUIC |
| `eyabt-cli` | أداة سطر أوامر: تشغيل جسر (`bridge`) وعقدة تجريبية (`node`) |

- `eyabt-sdk`: الرسائل والملفات والبث والخدمات والبوابة للتطبيقات.

## التشغيل والاختبار

```
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

## تجربة الجسر بين شبكتين (على جهازك)

- **النفق** بين الجسرين مشفّر ومتوثّق من الطرفين دايمًا (Noise XX + هوية Ed25519).
- **الرسائل** موقّعة ومشفّرة end-to-end **بـ forward secrecy**: كل رسالة ليها مفتاح بيتمسح بعد استخدامه، فتسريب المفاتيح الطويلة بعدين مايفكّش الرسايل القديمة. الجسر بيشوف الـ header بس، ومش بيمرّر أي إطار توقيعه مش سليم (يمنع انتحال `source_id` وتسميم الـ dedup وخطف المسارات).
- الجسر **مقفول افتراضيًا** ولازم `--enable`. كل الوصلات مشفّرة (النفق ووصلات الجيران). مراجعة الأمان: `SECURITY.md`.

```
# 1) كل جسر وكل عقدة ليها هوية. الأمر بيطبع الـ node ID (وبيعمل الملف بصلاحية 0600)
eyabt-cli id --identity-file a.key      # => ID_A
eyabt-cli id --identity-file b.key      # => ID_B
eyabt-cli id --identity-file alice.key  # => ID_ALICE
eyabt-cli id --identity-file bob.key    # => ID_BOB

# 2) جسر الجزيرة B (بيستنى النفق ومايقبلش غير A)
eyabt-cli bridge --enable --identity-file b.key --tunnel-peer ID_A \
    --local-listen 127.0.0.1:7002 --tunnel-listen 0.0.0.0:7100
# 3) جسر الجزيرة A (بيتصل بالنفق ومايقبلش غير B)
eyabt-cli bridge --enable --identity-file a.key --tunnel-peer ID_B \
    --local-listen 127.0.0.1:7001 --tunnel-connect <عنوان-B>:7100

# عقدة bob في الجزيرة B
eyabt-cli node --identity-file bob.key --connect 127.0.0.1:7002 --wait 30
# عقدة alice في الجزيرة A تبعت لـ bob (بالـ ID مش بالاسم)
eyabt-cli node --identity-file alice.key --connect 127.0.0.1:7001 --send ID_BOB:hello
```

- `--tunnel-peer ID` (موصى به): الجسر مايقبل غير الجسر صاحب الـ ID ده. شارك الـ ID، **ماتشاركش ملف الهوية أبدًا**.
- `--tunnel-any-peer`: التشفير شغال لكن مش هتعرف مين على الطرف التاني.
- أول رسالة لعقدة جديدة بتستنى مصافحة تلقائية (Hello) تعمل جلسة، والجلسة بتتجدد لوحدها كل 10 دقايق أو 1000 رسالة.

**حدود صريحة (v0.5):** مفتاح السلسلة *الحالي* لو اتسرق بيكشف الرسايل لحد التجديد الجاي (مفيش DH ratchet كامل)، وتشفير الرسائل بقى hybrid post-quantum (X25519 + ML-KEM-768) ووصلة الجسور كمان hybrid من v0.10 (ADR-0009)، والتواقيع (Ed25519) لسه كلاسيكية، والـ header (مين بيكلم مين ووقته وحجمه) ظاهر للجسور. الـ NAT traversal (QUIC punch) متجرب على loopback بس وبيشتغل مع cone NAT مش symmetric NAT، ولو الاتصال المباشر فشل فيه relay اختياري (v0.9). التفاصيل في `docs/adr/0003-e2e-and-admission.md` و `docs/adr/0004-forward-secrecy.md`.

## الرخصة

EYabT Community License v1.0 (مسودة) — شوف `LICENSING.md`. ملف `LICENSE` الحالي placeholder لحد ما المحامي يعتمد النص النهائي.


## نفق QUIC و NAT traversal (v0.6)
```bash
# الجسر B بيستنى على UDP:
eyabt-cli bridge --enable --identity-file b.key --tunnel-peer <ID_A> \
  --tunnel-transport quic --tunnel-listen 0.0.0.0:7300
# الجسر A بيتصل:
eyabt-cli bridge --enable --identity-file a.key --tunnel-peer <ID_B> \
  --tunnel-transport quic --tunnel-connect B_PUBLIC_IP:7300
# وضع NAT punch: B ورا NAT، بيبعت حزم لعنوان A العام، و A بيتصل بـ B من بورت ثابت
eyabt-cli bridge --enable ... --tunnel-transport quic --tunnel-listen 0.0.0.0:7300 --tunnel-punch A_PUBLIC_IP:PORT
```
التفاصيل والحدود: `docs/adr/0005-quic-and-nat-traversal.md`.

## اكتشاف العناوين تلقائيًا (v0.8)
```bash
# على أي سيرفر له عنوان عام:
eyabt-cli rendezvous --listen 0.0.0.0:7400
# على كل جسر (من غير ما تكتب عنوان الجسر التاني):
eyabt-cli bridge --enable --identity-file a.key --tunnel-peer <ID_B> --tunnel-rendezvous SERVER_IP:7400
eyabt-cli bridge --enable --identity-file b.key --tunnel-peer <ID_A> --tunnel-rendezvous SERVER_IP:7400
```
السيرفر مش موثوق: الهوية بتتأكد بين الجسرين نفسهم. التفاصيل والحدود في `docs/adr/0007-rendezvous.md`.

## Relay لو الاتصال المباشر فشل (v0.9)
```bash
eyabt-cli rendezvous --listen 0.0.0.0:7400 --relay --relay-kbps 500 --relay-pairs 20
```
الجسور بتجرّب الاتصال المباشر 5 ثواني الأول. لو فشل، الحزم المشفّرة بتعدّي من السيرفر وهو مش قادر يقراها.
`--force-relay` على الجسر بيعدّي المحاولة المباشرة. التفاصيل والحدود: `docs/adr/0008-relay-fallback.md`.

## الرسايل لحد offline (v0.11)
لازم تتكلموا مرة والاتنين online (بيتبادلوا مفتاح مؤقت لوحدهم). بعدها لو المستلم مقفول:
```bash
eyabt-cli node --identity-file alice.key --connect <الجسر> --send <BOB_ID>:"أشوفك بكرة" --wait 6
```
الرسالة بتستنى مشفّرة في الجسر (لحد 7 أيام) وبتوصل أول ما bob يتصل. ملف `alice.key.mail` فيه أسرار: متبعتوش لحد.
الحدود: `docs/adr/0010-store-and-forward.md`.

من v0.12 المرسل بيشوف `delivered to …` لما الرسالة توصل، ولو الجسر اتشغّل بـ `--mailbox-file bridge.mbox` البريد المستني بيفضل بعد إعادة تشغيله. التفاصيل: `docs/adr/0011-receipts-and-persistent-mailbox.md`.

## من غير كتابة عناوين على نفس الشبكة (v0.13)
على جهاز الجسر:
```bash
eyabt-cli bridge --enable --identity-file br.key --tunnel-any-peer --tunnel-listen 127.0.0.1:7100 \
    --local-listen 0.0.0.0:7001 --discoverable
```
على أي جهاز تاني في نفس الشبكة:
```bash
eyabt-cli node --identity-file me.key --connect auto --wait 30
```
الوصلة المحلية مشفّرة. عشان تقبل جسرك بس ضيف `--bridge <ID الجسر>`. التفاصيل: `docs/adr/0012-lan-discovery-and-local-relay.md` و `SECURITY.md`.

## الشات (v0.14)
```bash
eyabt-cli node --identity-file me.key --connect auto --chat
```
| الأمر | بيعمل إيه |
|---|---|
| `/me` | يطبع الـ ID بتاعك (ابعته لصاحبك) |
| `/add ahmed <ID>` | تسمّي الـ ID باسم |
| `/to ahmed` | تختار مين تكلمه |
| `/peers` | مين تعرفهم |
| `/quit` | خروج |

أي سطر تاني بيتبعت. لو حد كلمك وإنت لسه ماخترتش، ردك بيروحله. الأسماء محفوظة في `me.key.names`.

## الملفات والبوابة والبلوتوث والـ SDK (v0.16)
`LINK` = `--identity-file FILE --connect IP:PORT` (ويفضّل `--bridge ID`).
```
# استقبال ملفات من أجهزة محددة بس
eyabt-cli receive   LINK --from ALICE_ID --dir downloads
eyabt-cli send-file LINK --to BOB_ID --file photo.jpg

# بوابة إنترنت: مستخدمين ومواقع محددة بس
eyabt-cli gateway LINK --user ALICE_ID --host example.com --minutes 60
eyabt-cli fetch   LINK --gateway BOB_ID --url https://example.com/

# لأي لغة برمجة (شوف docs/API.md)
eyabt-cli api LINK
```

### بلوتوث (Linux، Serial Port Profile)
بعد ما تعمل pair بين الجهازين:
```
# جهاز الجسر
sudo sdptool add SP && sudo rfcomm watch 0 1        # بيطلّع /dev/rfcomm0 لما حد يتصل
eyabt-cli bridge --enable ... --serial /dev/rfcomm0
# الجهاز التاني
sudo rfcomm bind 0 BRIDGE_BT_ADDRESS 1
eyabt-cli api --identity-file me.key --connect serial:/dev/rfcomm0
```
`sdptool` محتاج BlueZ في وضع compat. **الخطوات دي متجربتش على بلوتوث حقيقي**؛ اللي اتجرب هو
نفس الكود على منفذ serial وهمي (pty). الشغل على Android و Windows و BLE لسه متعملش.

## تعدد القفزات (v0.17)
كل جهاز يوافق يمرر للناس يشغّل `relay` ويقول جيرانه مين. الأجهزة بتتصل بأقرب relay.
```
# R1
eyabt-cli relay --enable --identity-file r1.key --local-listen 0.0.0.0:7001
# R2 متصل بـ R1 ، و R3 متصل بـ R2 (ID بيطبعه أمر id)
eyabt-cli relay --enable --identity-file r2.key --local-listen 0.0.0.0:7001 --peer R1_IP:7001@R1_ID
eyabt-cli relay --enable --identity-file r3.key --local-listen 0.0.0.0:7001 --peer R2_IP:7001@R2_ID
# alice على R1 و carol على R3 يتراسلوا عادي
```
حدود: أقصى 8 قفزات، والجيران بتكتبهم بنفسك (مفيش اكتشاف مسارات تلقائي)، وأي حد يوصل للبورت
يقدر يتصل (استخدم `--block ID` لمنع حد). الـ relay بيشوف مين بيكلم مين، ومش بيقرا المحتوى.

## حماية المفاتيح (v0.17)
```
eyabt-cli passwd  --identity-file me.key            # كلمة سر (8 حروف على الأقل)
eyabt-cli block   --identity-file me.key --id ID    # و unblock و blocked
eyabt-cli revoke  --identity-file me.key            # شهادة إلغاء: اعملها بدري واحفظها offline
eyabt-cli rotate  --identity-file me.key            # مفتاح جديد + شهادة تبعتها لأصحابك
eyabt-cli accept-certificate --identity-file me.key --certificate "EYROT1:..."
```
- للبرامج من غير كتابة يدوية: `EYABT_PASSPHRASE` (أي برنامج بنفس المستخدم ممكن يقراه).
- لو نسيت كلمة السر، المفتاح راح.
- بعد `rotate` المفتاح القديم بيفضل في `me.key.old`؛ امسحه لما تطمن.
- ملفات الأسماء وقائمة الحظر وصندوق الجسر **مش** متشفرة.

## التجربة على شبكة حقيقية
الخطوات في `docs/REAL-NETWORK-TEST.md`.
