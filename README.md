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
| `eyabt-transport-tcp` | وصلة TCP حقيقية (frames بطول مسبق، thread قراءة، backpressure) |
| `eyabt-cli` | أداة سطر أوامر: تشغيل جسر (`bridge`) وعقدة تجريبية (`node`) |

## التشغيل والاختبار

```
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

## تجربة الجسر بين شبكتين (على جهازك)

النفق بين الجسرين **مشفّر ومتوثّق من الطرفين دايمًا** (Noise XX + هوية Ed25519). الجسر **مقفول افتراضيًا** ولازم `--enable`. وصلات الجيران المحلية (والعقد التجريبية) لسه مش مشفرة، فالأداة بترفض أي عنوان محلي غير loopback إلا لو مررت `--insecure-plaintext`.

```
# 1) كل جسر ليه هوية. الأمر بيطبع الـ node ID (وبيعمل الملف لو مش موجود، صلاحياته 0600)
eyabt-cli id --identity-file a.key     # => ID_A
eyabt-cli id --identity-file b.key     # => ID_B

# 2) جسر الجزيرة B (بيستنى النفق ومايقبلش غير A)
eyabt-cli bridge --enable --identity-file b.key --tunnel-peer ID_A \
    --local-listen 127.0.0.1:7002 --tunnel-listen 0.0.0.0:7100
# 3) جسر الجزيرة A (بيتصل بالنفق ومايقبلش غير B)
eyabt-cli bridge --enable --identity-file a.key --tunnel-peer ID_B \
    --local-listen 127.0.0.1:7001 --tunnel-connect <عنوان-B>:7100

# عقدة bob في الجزيرة B
eyabt-cli node --name bob --connect 127.0.0.1:7002 --wait 30
# عقدة alice في الجزيرة A تبعت لـ bob
eyabt-cli node --name alice --connect 127.0.0.1:7001 --send bob:hello
```

- `--tunnel-peer ID` (موصى به): الجسر مايقبل غير الجسر صاحب الـ ID ده. شارك الـ ID، **ماتشاركش ملف الهوية أبدًا**.
- `--tunnel-any-peer`: التشفير شغال لكن مش هتعرف مين على الطرف التاني.
- النفق بيرجع يتصل لوحده لو وقع. ملف الهوية لو ضاع = ID جديد.

**حدود صريحة (v0.3):** التشفير على مستوى الوصلة فقط؛ الجسر لسه بيشوف الـ header. مفيش تشفير end-to-end للـ payload ولا توقيع لكل حزمة لسه (يعني `source_id` ممكن يتزوّر من عقدة محلية). مفيش NAT traversal، ولازم عنوان قابل للوصول لأحد الجسرين.

## الرخصة

EYabT Community License v1.0 (مسودة) — شوف `LICENSING.md`. ملف `LICENSE` الحالي placeholder لحد ما المحامي يعتمد النص النهائي.
