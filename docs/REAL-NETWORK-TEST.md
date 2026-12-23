# تجربة EYabT على شبكة حقيقية

الهدف: نعرف الاتصال المباشر (NAT punch) بينجح ولا بيحتاج relay. كل اللي اتجرب لحد دلوقتي على جهاز واحد.

## المطلوب
- سيرفر Linux x86_64 بعنوان عام (VPS صغير)، وبورت UDP مفتوح (هنا 7400).
- جهازين على شبكتين مختلفتين (مثلًا نت البيت، ولابتوب على hotspot موبايل).
- البرنامج على التلاتة: `cargo build --release -p eyabt-cli` (الناتج `target/release/eyabt-cli`).

## 1. على السيرفر
```bash
./eyabt-cli rendezvous --listen 0.0.0.0:7400 --relay --relay-kbps 500 --relay-pairs 5
```

## 2. على كل جهاز: اعمل هوية وخد الـ ID
```bash
./eyabt-cli id --identity-file bridge.key    # للجسر
./eyabt-cli id --identity-file node.key      # للعقدة
```
ابعت الـ ID بس. ملف `.key` سر ومتبعتوش لحد.

## 3. الجسرين (خلال 60 ثانية من بعض)
```bash
./eyabt-cli bridge --enable --identity-file bridge.key --tunnel-peer <ID_الجسر_التاني> \
  --tunnel-rendezvous <SERVER_IP>:7400 2>&1 | tee bridge.log
```

## 4. العقد (terminal تاني على نفس الجهاز)
```bash
# الجهاز 2 يستنى
./eyabt-cli node --identity-file node.key --connect 127.0.0.1:7001 --wait 120
# الجهاز 1 يبعت
./eyabt-cli node --identity-file node.key --connect 127.0.0.1:7001 --send <ID_عقدة_الجهاز2>:hello --wait 10
```

## 5. ابعتلي
- سطر `direct path to ...` أو `direct path failed: relaying ...` من الجسرين.
- آخر سطر `tunnel up | ...`، وهل الرسالة وصلت.
- نوع الشبكتين (ADSL، فايبر، 4G، واي فاي شغل) وشركة النت.

الـ logs فيها عناوين IP العامة بتاعتك. امسحها لو هتنشرها في مكان عام.

## لو ما اشتغلش
| اللي بيظهر | السبب المحتمل |
|---|---|
| `rendezvous server did not answer` | بورت UDP مقفول على السيرفر أو firewall |
| `the other bridge did not show up` | الجسر التاني مش شغال، أو الـ ID غلط |
| `offers no relay` | السيرفر اتشغّل من غير `--relay` |
| اتصل ومفيش `tunnel up` | ابعت الـ logs كلها |
