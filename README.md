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

## التشغيل

```
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

## الرخصة

EYabT Community License v1.0 (مسودة) — شوف `LICENSING.md`. ملف `LICENSE` الحالي placeholder لحد ما المحامي يعتمد النص النهائي.
