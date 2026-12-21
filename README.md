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
| `eyabt-cli` | أداة سطر أوامر: تشغيل جسر (`bridge`) وعقدة تجريبية (`node`) |

## التشغيل والاختبار

```
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

## تجربة الجسر بين شبكتين (على جهازك)

- **النفق** بين الجسرين مشفّر ومتوثّق من الطرفين دايمًا (Noise XX + هوية Ed25519).
- **الرسائل** موقّعة ومشفّرة end-to-end **بـ forward secrecy**: كل رسالة ليها مفتاح بيتمسح بعد استخدامه، فتسريب المفاتيح الطويلة بعدين مايفكّش الرسايل القديمة. الجسر بيشوف الـ header بس، ومش بيمرّر أي إطار توقيعه مش سليم (يمنع انتحال `source_id` وتسميم الـ dedup وخطف المسارات).
- الجسر **مقفول افتراضيًا** ولازم `--enable`. وصلات الجيران المحلية نفسها مش مشفرة (الـ payload مشفّر، الـ header لأ)، فالأداة بترفض عنوان محلي غير loopback إلا لو مررت `--insecure-plaintext`.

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

**حدود صريحة (v0.5):** مفتاح السلسلة *الحالي* لو اتسرق بيكشف الرسايل لحد التجديد الجاي (مفيش DH ratchet كامل)، ومفيش تشفير post-quantum لسه، والـ header (مين بيكلم مين ووقته وحجمه) ظاهر للجسور. مفيش NAT traversal، ولازم عنوان قابل للوصول لأحد الجسرين. التفاصيل في `docs/adr/0003-e2e-and-admission.md` و `docs/adr/0004-forward-secrecy.md`.

## الرخصة

EYabT Community License v1.0 (مسودة) — شوف `LICENSING.md`. ملف `LICENSE` الحالي placeholder لحد ما المحامي يعتمد النص النهائي.
