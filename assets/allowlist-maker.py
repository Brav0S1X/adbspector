import json, re, html, sys, pathlib, os
src = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else "report.html")
out = pathlib.Path(sys.argv[2] if len(sys.argv) > 2 else "allowlist.json")
schema_version = 1
entries = []
seen = set()
if out.exists():
    if not out.is_file():
        sys.exit(f"[X] Error: Target path '{out}' is not a valid regular file.")
    try:
        raw_content = out.read_text(encoding="utf-8")
        if raw_content.strip():
            data = json.loads(raw_content)
            if not isinstance(data, dict):
                sys.exit(f"[X] Schema Error: Root element of '{out}' must be a JSON object.")
            schema_version = data.get("schemaVersion", 1)
            raw_entries = data.get("entries", [])
            if not isinstance(raw_entries, list):
                sys.exit(f"[X] Schema Error: 'entries' field in '{out}' must be a list.")
            for idx, item in enumerate(raw_entries):
                if not isinstance(item, dict):
                    continue
                pkg = str(item.get("packageName", "")).strip()
                cert = str(item.get("certificateSha256", "")).strip().upper()
                if pkg and cert:
                    entries.append(item)
                    seen.add((pkg, cert))
    except json.JSONDecodeError as err:
        sys.exit(f"[X] JSON Parsing Error in '{out}' at line {err.lineno}, col {err.colno}: {err.msg}")
    except PermissionError:
        sys.exit(f"[X] Permission Denied: Unable to read target file '{out}'.")
    except OSError as err:
        sys.exit(f"[X] OS I/O Error reading '{out}': {err.strerror or err}")
if not src.exists():
    sys.exit(f"[X] Error: Source report file '{src}' does not exist.")
if not src.is_file():
    sys.exit(f"[X] Error: Source report path '{src}' is not a regular file.")
try:
    text = src.read_text(encoding="utf-8", errors="ignore")
except PermissionError:
    sys.exit(f"[X] Permission Denied: Cannot access source report '{src}'.")
except OSError as err:
    sys.exit(f"[X] OS I/O Error reading '{src}': {err.strerror or err}")
m = re.search(r"<details>.*?</details>", text, re.S)
audit = m.group(0) if m else text
added_count = 0
for row in re.findall(r"<tr>(.*?)</tr>", audit, re.S):
    cells = re.findall(r"<td>(.*?)</td>", row, re.S)
    if len(cells) < 6:
        continue
    pkg = html.unescape(re.sub(r"<.*?>", "", cells[0])).strip()
    identity = html.unescape(re.sub(r"<.*?>", "", cells[3])).strip()
    artifacts = html.unescape(re.sub(r"<.*?>", "", cells[5]))
    signers = set(re.findall(r"signer SHA-256 ([A-Fa-f0-9]{64})", artifacts))
    if not re.match(r"^[A-Za-z][\w]*(\.[\w]+)+$", pkg) or len(signers) != 1:
        continue
    signer = signers.pop().upper()
    if (pkg, signer) in seen:
        continue
    seen.add((pkg, signer))
    entries.append({
        "packageName": pkg,
        "certificateSha256": signer,
        "publisher": "mrkia.ir",
        "verificationSource": "apksigner",
        "note": f"auto-extracted; identity={identity}"
    })
    added_count += 1
try:
    payload = json.dumps({"schemaVersion": schema_version, "entries": entries}, indent=2, ensure_ascii=False)
except (TypeError, ValueError) as err:
    sys.exit(f"[X] Serialization Error: Failed to serialize entries to JSON: {err}")
tmp_out = out.parent / f"{out.name}.tmp.{os.getpid()}"
try:
    out.parent.mkdir(parents=True, exist_ok=True)
    tmp_out.write_text(payload, encoding="utf-8")
    tmp_out.replace(out)
except PermissionError:
    if tmp_out.exists():
        tmp_out.unlink(missing_ok=True)
    sys.exit(f"[X] Permission Denied: Cannot write to '{out}' or directory.")
except OSError as err:
    if tmp_out.exists():
        tmp_out.unlink(missing_ok=True)
    sys.exit(f"[X] OS I/O Error while saving allowlist: {err.strerror or err}")
print(f"[+] Appended {added_count} new pins | Total: {len(entries)} entries -> {out}")