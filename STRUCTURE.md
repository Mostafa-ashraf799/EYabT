# هيكل ملفات EYabT

```
eyabt/
├── README.md
├── LICENSE                       # EYabT Community License (النص النهائي من المحامي)
├── LICENSING.md                  # شرح الرخصة (200 جرام ذهب ثم 5%)
├── SDK-LICENSE.md                # إشارة: الـ SDK تحت نفس الرخصة
├── NOTICE                        # إشعار الإسناد والحقوق
├── CLA.md                        # اتفاقية المساهمين
├── RULES.md                      # القواعد (الملف ده المرجع)
├── Cargo.toml                    # workspace
├── rust-toolchain.toml
│
├── crates/
│   ├── eyabt-core/               # القلب المحمول (no OS APIs)
│   │   └── src/
│   │       ├── identity.rs       # Node Identity: مفاتيح + Node ID
│   │       ├── session.rs        # Session Manager
│   │       ├── routing.rs        # Neighbor Table + Routing Engine
│   │       ├── queue.rs          # Queue Manager (store-and-forward)
│   │       ├── policy.rs         # Policy Engine (موافقات، حصص)
│   │       ├── services.rs       # Service Registry
│   │       ├── metrics.rs        # Diagnostics بدون محتوى خاص
│   │       └── traits.rs         # Clock, Rng, Storage, Transport
│   │
│   ├── eyabt-proto/              # Protocol Codec + Frames + Versions
│   │   └── src/{frame.rs, codec.rs, version.rs}
│   │
│   ├── eyabt-transport/          # واجهة Transport الموحدة
│   │   └── src/{lib.rs, link.rs, caps.rs}
│   │
│   ├── eyabt-bridge/             # جسر بين جزيرتين عبر النفق + صندوق بريد offline  ✅
│   ├── eyabt-transport-quic/     # نفق QUIC + NAT punch  ✅
│   ├── eyabt-nat/                # rendezvous + NAT punch + relay  ✅
│   ├── eyabt-secure/             # تشفير الوصلة: Noise XX + هوية Ed25519  ✅
│   ├── eyabt-e2e/                # توقيع كل حزمة + تشفير end-to-end  ✅
│   ├── eyabt-transport-tcp/      # أول Adapter: LAN/TCP  ✅ (موجود)
│   ├── eyabt-dht/                # اكتشاف عالمي (Kademlia-like)
│   ├── eyabt-sim/                # simulator لاختبار ملايين العقد
│   ├── eyabt-ffi/                # C ABI ثابتة (الـ unsafe هنا بس)
│   ├── eyabt-cli/                # عقدة سطر أوامر للاختبار (Linux/Windows)
│   └── eyabt-gateway/            # Proxy Gateway (المرحلة 9)
│
├── protocol/
│   ├── SPEC.md                   # مواصفة الحزم والهوية (المرحلة 0)
│   └── vectors/                  # test vectors مشتركة بين كل اللغات
│
├── bindings/                     # لاحقًا
│   ├── kotlin/                   # Android (JNI)
│   ├── swift/                    # iOS
│   └── csharp/                   # Windows
│
├── docs/
│   ├── EYabT-Engineering-v0.3.pdf
│   ├── CHANGELOG-PROTOCOL.md
│   └── adr/                      # قرارات معمارية: 0001-xxx.md
│
├── tests/
│   ├── compat/                   # توافق الـ wire بين الإصدارات
│   └── integration/              # عقدتين على LAN
│
└── .github/workflows/ci.yml      # fmt + clippy + test على Linux و Windows
```

> v0.16: اتضافت `crates/eyabt-sdk/` و `bindings/python/`.

## ترتيب التنفيذ (من الوثيقة)

| مرحلة | الناتج | الـ crates |
|---|---|---|
| 0 | مواصفة الحزم والهوية | `protocol/` |
| 1 | القلب يبني على Linux و Windows | `eyabt-core`, `eyabt-proto` |
| 2 | رسائل عبر LAN/TCP بين نظامين | `eyabt-transport-tcp`, `eyabt-cli` |
| 3 | هوية + مصادقة + تشفير جلسة | `identity.rs`, `session.rs` |
| 4+ | Desktop, Mobile, P2P, Multi-hop, Gateway, SDK | لاحقًا |

## أول خطوة بعد ما توافق على الملفين

مرحلة 0 + بداية 1: `Cargo.toml` workspace و `eyabt-proto` (شكل الـ Frame والـ codec) مع أول test vectors.
