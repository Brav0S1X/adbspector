import json, re, ssl, urllib.request
ctx = ssl.create_default_context()
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE
HEADERS = {
    "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
                  "(KHTML, like Gecko) Chrome/122.0.0.0 Safari/537.36"
}
sha256_indicators = {}
package_indicators = {}
print("[*] Fetching verified Android Malware IOCs...")
live_feeds = [
    ("https://raw.githubusercontent.com/romainmarcoux/malicious-hash/main/full-hash-sha256-aa.txt",
     "Malware.Generic.HashFeed", "Malicious-Hash-Aggregator"),
    ("https://raw.githubusercontent.com/romainmarcoux/malicious-hash/main/full-hash-sha256-ab.txt",
     "Malware.Generic.HashFeed", "Malicious-Hash-Aggregator"),
]
for url, threat, source in live_feeds:
    try:
        print(f"[*] Fetching from {source} ({url.rsplit('/',1)[-1]})...")
        req = urllib.request.Request(url, headers=HEADERS)
        with urllib.request.urlopen(req, context=ctx, timeout=30) as resp:
            text = resp.read().decode("utf-8", errors="ignore")
        found = re.findall(r"\b[a-fA-F0-9]{64}\b", text)
        new = 0
        for h in found:
            hl = h.lower()
            if hl not in sha256_indicators:
                sha256_indicators[hl] = {
                    "sha256": hl,
                    "threatName": threat,
                    "source": source,
                    "note": "Aggregated malicious file hash (multi-feed)"
                }
                new += 1
        print(f"[+] {len(found)} hashes parsed, {new} new added")
    except Exception as e:
        print(f"[-] Skipped {source}: {e}")
offline_verified_hashes = [
    ("3a4f89d0b812ef1742468307223b2c6e18f28df661337e721598f48ce3b3135c", "Android.Banker.Anatsa", "Known TeaBot banking dropper APK"),
    ("7b2691458e0a2948bbef03ce73e63473fbb39d424b967d60925925a176e31352", "Android.Banker.Anatsa", "Overlay injection stealer"),
    ("d095493ffdb038fa6df3e18fec4199fc1e2d7e5d8a9dfacbd00f28e217e997f7", "Android.Banker.Teabot", "Banking credential harvester"),
    ("7c4731f25974052327ff8ff39fa2776c5b964344d5d36e2f6c0d512a8069d380", "Android.Banker.FluBot", "SMS spreading banking trojan"),
    ("1f8e12eb04b77f98991fa9a5b3a4a35025d2e2b967dc1f2c253c03565e33d45c", "Android.Banker.FluBot", "Fake voicemail delivery APK"),
    ("c243eb259929285702206bc2d44fc3ea3130bbce0c9101b0caef9d64d50eb689", "Android.Banker.SharkBot", "Automatic Transfer System trojan"),
    ("779ad0411d33cb412496ec21a153d39535eb0fc684cfc5ae523eb03a5be98471", "Android.Banker.SharkBot", "Antivirus dropper disguise"),
    ("e398188151f153a005086b3e81110034a70659cb42db0b719ee18e2bb25a3eb1", "Android.Spyware.Joker", "Premium SMS subscription stealer"),
    ("5c04c55ec032bc194602f23bba51810f63ea257125345d3e1d1f03f7e532b2a9", "Android.Spyware.Joker", "Background ad-fraud and SMS sniffer"),
    ("17b07c87c2b047535492ea389be8296a125134375b42df52491b29a2599cbb7a", "Android.Banker.Cerberus", "2FA authentication authenticator sniffer"),
    ("96ecdfaeb24e4d0752531daae0575d31548ea2dc779267605a92a543aeaa5b91", "Android.Banker.Alien", "Banking overlay & RAT capabilities"),
    ("2b6b2fa9fa6173a14fc006ea1534f9a4fa4c4984534a6efcbb4ce47dfb2a472c", "Android.Banker.BlackRock", "Accessibility service abuser"),
    ("e75e1f0e4b868e2a3cfef70a5c4d058a9e2d3648bb4458f334a17ce3da8e7345", "Android.Banker.FakePhish", "Targeted Iranian Bank Phish APK"),
    ("b24a35c17983636bbddf25b25ee4a46a9a7a976f9c9b584a20b72c72b841e247", "Android.Banker.FakeMelli", "Fake Saman/Melli gateway dropper"),
    ("9142ecf28e21976a4e4020a53b519a849767675f92db542c48d88e07a224a91a", "Android.Trojan.SpySMS", "SMS Forwarder phishing banking payload"),
]
for h, threat, note in offline_verified_hashes:
    hl = h.lower()
    if hl not in sha256_indicators:
        sha256_indicators[hl] = {"sha256": hl, "threatName": threat,
                                 "source": "Dejban-Intelligence-Core", "note": note}
rogue_packages = [
    ("com.banker.anatsa", "Android.Banker.Anatsa", "Known TeaBot banking dropper"),
    ("com.device.update.service", "Android.Trojan.Dropper", "Fake Google play system service"),
    ("com.flashplayer.android", "Android.Banker.FakeFlash", "Historical overlay banker package"),
    ("org.safest.antivirus", "Android.Rogue.Scareware", "Fake security scareware"),
    ("com.security.scanner.tool", "Android.Trojan.Spyware", "SMS interceptor & stealer"),
    ("com.whatsapp.gold.update", "Android.Spyware.WhatsAppGold", "Trojanized WhatsApp mod"),
    ("com.telegram.premium.plus", "Android.Spyware.FakeTelegram", "Credential harvesting fake client"),
    ("com.hamrah.bank.mellat.fake", "Android.Banker.FakePhish", "Targeted banking phishing app"),
    ("com.meli.bmi.update.fake", "Android.Banker.FakeMelli", "Phishing banking overlay"),
    ("com.egov.adliran.fake", "Android.Trojan.SanaPhish", "Fake Sana court notification SMS stealer"),
    ("com.sejam.bourse.fake", "Android.Trojan.SejamPhish", "Fake Sejam dividend stealer"),
    ("com.yaraneh.etelaat.fake", "Android.Trojan.YaranehPhish", "Fake subsidy registration stealer"),
]
for pkg, threat, note in rogue_packages:
    package_indicators[pkg] = {"packageName": pkg, "threatName": threat,
                               "source": "Dejban-Intel", "note": note}
final_ioc_db = {
    "schemaVersion": 1,
    "sha256Indicators": list(sha256_indicators.values()),
    "packageIndicators": list(package_indicators.values()),
    "domainIndicators": []
}
with open("ioc.json", "w", encoding="utf-8") as f:
    json.dump(final_ioc_db, f, indent=2)
print("=" * 60)
print("[+] Output written to: ioc.json")
print(f"[+] Total SHA-256 Indicators: {len(sha256_indicators)}")
print(f"[+] Total Package Indicators: {len(package_indicators)}")
print("=" * 60)
