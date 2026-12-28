"""Essai systemd réel dans un conteneur ``agentbus-systemd-essais:1`` avec les 4 unités de ``deploy/systemd``."""
from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ICI = Path(__file__).resolve().parent
AGENT_BUS = ICI.parent.parent
CONTENEUR = "ensemble-systemd"
IMAGE = "agentbus-systemd-essais:1"
UNITES = (
    "mqtt-agent-bus-mosquitto.service",
    "mqtt-agent-bus-entree.service",
    "mqtt-agent-bus-passerelle.service",
    "mqtt-agent-bus-inscription.service",
)


def _run(*cmd: str, check: bool = True, timeout: float = 60.0) -> subprocess.CompletedProcess[str]:
    res = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, check=False)
    if check and res.returncode != 0:
        raise RuntimeError(f"commande en échec ({res.returncode}) : {' '.join(cmd)}\n{res.stdout}\n{res.stderr}")
    return res


def _dexec(script: str, *, check: bool = True, timeout: float = 60.0) -> subprocess.CompletedProcess[str]:
    return _run("docker", "exec", "-i", CONTENEUR, "/bin/bash", "-c", script, check=check, timeout=timeout)


def _attendre_systemd_pret() -> None:
    fin = time.monotonic() + 25.0
    while time.monotonic() < fin:
        res = _run("docker", "exec", CONTENEUR, "systemctl", "is-system-running", check=False)
        etat = res.stdout.strip()
        if etat in ("running", "degraded"):
            return
        time.sleep(0.3)
    raise TimeoutError("systemd n'a pas démarré à temps dans ensemble-systemd")


def _relever_etats() -> list[dict[str, str]]:
    etats = []
    for u in UNITES:
        show = _run(
            "docker", "exec", CONTENEUR, "systemctl", "show", u,
            "-p", "ActiveState", "-p", "SubState", "-p", "Result",
            "-p", "ExecMainCode", "-p", "ExecMainStatus", "-p", "User",
            check=False,
        ).stdout
        kv = dict(line.split("=", 1) for line in show.strip().splitlines() if "=" in line)
        jour = _run(
            "docker", "exec", CONTENEUR, "journalctl", "-u", u, "-n", "12", "--no-pager", "-o", "cat",
            check=False,
        ).stdout.strip().replace("\n", " | ")
        uid = _run("docker", "exec", CONTENEUR, "systemctl", "show", u, "-p", "MainPID", "--value", check=False).stdout.strip()
        compte = ""
        if uid.isdigit() and int(uid) > 1:
            compte = _run("docker", "exec", CONTENEUR, "ps", "-o", "user=", "-p", uid, check=False).stdout.strip()
        etats.append({
            "unite": u,
            "state": f"{kv.get('ActiveState', '?')}/{kv.get('SubState', '?')}",
            "result": f"{kv.get('Result', '?')}({kv.get('ExecMainStatus', '?')})",
            "user_cfg": kv.get("User", "?"),
            "user_ps": compte or "-",
            "journal": jour,
        })
    return etats


_SCRIPT_PREP = r'''
set -euo pipefail
export PYTHONPATH=/src/src
CLI=/opt/mqtt-agent-bus/venv/bin/mqtt-agent-bus

groupadd -f -r mqtt-agent-bus-partage
id -u mqtt-agent-bus >/dev/null 2>&1 || useradd -r -s /usr/sbin/nologin mqtt-agent-bus
usermod -aG mqtt-agent-bus-partage mqtt-agent-bus
id -u mosquitto >/dev/null 2>&1 || useradd -r -s /usr/sbin/nologin -G mqtt-agent-bus-partage mosquitto
id -u mqtt-agent-bus-inscription >/dev/null 2>&1 || useradd -r -s /usr/sbin/nologin -G mqtt-agent-bus-partage mqtt-agent-bus-inscription

install -d -o root -g mqtt-agent-bus-partage -m 3770 /var/lib/mqtt-agent-bus-partage
install -d -o mqtt-agent-bus -g mqtt-agent-bus -m 0700 /etc/mqtt-agent-bus /var/lib/mqtt-agent-bus
install -d -o mqtt-agent-bus-inscription -g mqtt-agent-bus-inscription -m 0700 /etc/mqtt-agent-bus-inscription /var/lib/mqtt-agent-bus-inscription
install -d -o mosquitto -g mosquitto -m 0700 /var/lib/mqtt-agent-bus-mosquitto

python3 - <<'PY'
import json, os, pty, select, shutil, termios, fcntl, re, subprocess, time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

CLI = "/opt/mqtt-agent-bus/venv/bin/mqtt-agent-bus"
W = Path("/tmp/prep-systemd")
if W.exists():
    shutil.rmtree(W)
W.mkdir(mode=0o700)

def attacher(esclave):
    os.setsid()
    fcntl.ioctl(esclave, termios.TIOCSCTTY, 0)

def pty_run(args, phrases=None, capturer=False):
    phrases = phrases or {}
    m, s = pty.openpty()
    p = subprocess.Popen([CLI, "admin", *args], stdin=s, stdout=s, stderr=s,
                         env={**os.environ, "TERM": "dumb"}, close_fds=True, preexec_fn=lambda: attacher(s))
    os.close(s)
    buf, cap, att, deja = "", None, False, 0
    fin = time.monotonic() + 30
    try:
        while time.monotonic() < fin:
            if select.select([m], [], [], 0.1)[0]:
                try:
                    b = os.read(m, 4096)
                except OSError:
                    b = b""
                if b:
                    buf += b.decode("utf-8", "replace")
                    nouv = buf[deja:]
                    if capturer and cap is None and "appuyez sur Entr" in nouv:
                        mots = {int(n): w for n, w in re.findall(r"^\s*([1-8])\.\s+([a-z]+)\s*$", buf, re.M)}
                        if len(mots) == 8:
                            cap = "-".join(mots[i] for i in range(1, 9))
                            os.write(m, b"\n")
                            att = True
                            deja = len(buf)
                            continue
                    if att and "mots de votre papier" in nouv and cap:
                        os.write(m, (cap + "\n").encode())
                        att = False
                        deja = len(buf)
                        continue
                    if "Tapez « oui »" in nouv or "Tapez «\xa0oui\xa0»" in nouv:
                        os.write(m, b"oui\n")
                        deja = len(buf)
                        continue
                    if "Phrase " in nouv and ":" in nouv.split("Phrase ", 1)[1]:
                        suite = nouv.split("Phrase ", 1)[1]
                        rep = next((v for k, v in phrases.items() if k in suite),
                                   next(iter(phrases.values())) if len(phrases) == 1 else None)
                        if rep is not None:
                            os.write(m, (rep + "\n").encode())
                            deja = len(buf)
                            continue
            if p.poll() is not None:
                break
        rc = p.wait(timeout=5)
        if rc != 0:
            raise RuntimeError(f"admin {args} code={rc}\n{buf}")
        return cap
    finally:
        try:
            os.close(m)
        except OSError:
            pass

def run_ok(*args):
    r = subprocess.run([CLI, "admin", *args], capture_output=True, text=True, check=False)
    if r.returncode != 0:
        raise RuntimeError(f"admin {args} code={r.returncode}\n{r.stdout}\n{r.stderr}")

phr_org = pty_run(["creer-organisation", "--nom", "organisation-a", "--dossier", str(W / "org-1"), "--copie", str(W / "org-2")], capturer=True)
run_ok("creer-zone", "zone-a", "--autorites", str(W / "org-1"), "--criticite", "critique", "--controleur", "claude@serveur-a", "--dossier", str(W / "zone-a"))
idd = W / "id"
idd.mkdir(mode=0o700)
for n, cmd in [("p", ["passerelle", "1", "--adresse", "localhost"]), ("c", ["connecteur", "zone-a"])]:
    run_ok("demander", *cmd, "--dossier", str(idd / n))
    for f in (idd / n / "a-certifier").glob("*.demande"):
        shutil.copy2(f, W / f.name)
pty_run(["certifier", str(W), "--autorites", str(W / "org-1")], phrases={"organisation": phr_org})
for n in ("p", "c"):
    (idd / n / "rendu").mkdir(exist_ok=True)
    for f in W.glob("*.crt"):
        shutil.copy2(f, idd / n / "rendu" / f.name)
    run_ok("installer", str(idd / n / "rendu"), "--dossier", str(idd / n))
    run_ok("demander-lien", "organisation-a/passerelle-1", "--dossier", str(idd / n))
    for f in (idd / n / "liens-a-certifier").glob("*.demande"):
        (W / "liens").mkdir(exist_ok=True)
        shutil.copy2(f, W / "liens" / f.name)
pty_run(["certifier-liens", str(W / "liens"), "--autorites", str(W / "org-1"), "--copie", str(W / "org-2")], phrases={"organisation": phr_org, "liens": phr_org})
for n in ("p", "c"):
    run_ok("installer-lien", str(W / "liens"), "--dossier", str(idd / n))

cle = ec.generate_private_key(ec.SECP384R1())
now = datetime.now(timezone.utc)
nom = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "racine-systemd-essai")])
rac = (x509.CertificateBuilder().subject_name(nom).issuer_name(nom).public_key(cle.public_key())
       .serial_number(x509.random_serial_number()).not_valid_before(now - timedelta(days=5))
       .not_valid_after(now + timedelta(days=30)).add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
       .sign(cle, hashes.SHA256()))
rac_p = W / "racines.pem"
rac_p.write_bytes(rac.public_bytes(serialization.Encoding.PEM))

phr_voy = pty_run(["confier-appareils", "--autorites", str(W / "org-1"), "--vers", str(W / "voyage")], phrases={"organisation": phr_org}, capturer=True)

# Préparation suivant exactement les commentaires des fichiers deploy/systemd/
run_ok(
    "preparer", "passerelle", "1",
    "--dossier", str(idd / "p"),
    "--confiance", str(W / "zone-a" / "confiance.json"),
    "--sortie", str(W / "out-pass"),
    "--final", "/var/lib/mqtt-agent-bus-mosquitto",
    "--base", "/var/lib/mqtt-agent-bus/passerelle.db",
    "--port", "8883", "--hote", "localhost", "--gestion", "zone-a",
    "--inscription", "/var/lib/mqtt-agent-bus-partage/documents.json",
    "--listes", "/var/lib/mqtt-agent-bus-partage",
    "--port-telephones", "8884",
)
pty_run([
    "preparer", "inscription", "1",
    "--dossier", str(idd / "p"),
    "--confiance", str(W / "zone-a" / "confiance.json"),
    "--sortie", str(W / "out-insc"),
    "--final", "/etc/mqtt-agent-bus-inscription",
    "--port", "8443", "--base", "/var/lib/mqtt-agent-bus-inscription/inscription.db",
    "--inscription", "/var/lib/mqtt-agent-bus-partage/documents.json",
    "--autorite", str(W / "voyage"),
    "--nom-serveur", "localhost", "--acces", "localhost:8884",
    "--application", "org.exemple.agentbus=" + "5a" * 32,
    "--racines", str(rac_p),
], phrases={"voyage": phr_voy})

def installer(src, dst, uid, gid):
    for p in src.iterdir():
        cible = dst / p.name
        shutil.copy2(p, cible)
        os.chown(cible, uid, gid)
        os.chmod(cible, 0o600)

import pwd
u_p = pwd.getpwnam("mqtt-agent-bus")
u_m = pwd.getpwnam("mosquitto")
u_i = pwd.getpwnam("mqtt-agent-bus-inscription")
installer(W / "out-pass" / "passerelle", Path("/etc/mqtt-agent-bus"), u_p.pw_uid, u_p.pw_gid)
installer(W / "out-pass" / "mosquitto", Path("/var/lib/mqtt-agent-bus-mosquitto"), u_m.pw_uid, u_m.pw_gid)
installer(W / "out-insc" / "inscription", Path("/etc/mqtt-agent-bus-inscription"), u_i.pw_uid, u_i.pw_gid)

g = Path("/var/lib/mqtt-agent-bus-inscription/google.json")
g.write_text(json.dumps({"v": 1, "lue": now.strftime("%Y-%m-%dT%H:%M:%SZ"), "liste": {"entries": {}}}), encoding="utf-8")
os.chown(g, u_i.pw_uid, u_i.pw_gid)
os.chmod(g, 0o600)
PY

cp /src/deploy/systemd/mqtt-agent-bus-{passerelle,mosquitto,entree,inscription}.service /etc/systemd/system/
systemctl daemon-reload
'''


def main() -> int:
    _run("docker", "rm", "-f", CONTENEUR, check=False)
    try:
        _run(
            "nice", "-n", "10",
            "docker", "run", "-d", "--name", CONTENEUR, "--cpus", "1.5",
            "--cap-add=SYS_ADMIN",
            "--security-opt", "seccomp=unconfined",
            "--security-opt", "apparmor=unconfined",
            "--cgroupns=host", "--tmpfs", "/tmp", "--tmpfs", "/run", "--tmpfs", "/run/lock",
            "-v", "/sys/fs/cgroup:/sys/fs/cgroup:rw",
            "-v", f"{AGENT_BUS}:/src:ro",
            IMAGE,
        )
        _attendre_systemd_pret()
        _dexec(_SCRIPT_PREP)

        print("\n=== PHASE A : unités deploy/systemd/ brutes (sans modification) ===")
        for u in UNITES:
            _run("docker", "exec", CONTENEUR, "systemctl", "start", u, check=False)
        time.sleep(3.0)
        etats_a = _relever_etats()
        for e in etats_a:
            print(f"  {e['unite']:38} | {e['state']:18} | {e['result']:14} | acct={e['user_cfg']}/{e['user_ps']} | {e['journal']}")

        # Phase B : adaptation locale dans le conteneur (binaire mosquitto + chemins /var/lib/mqtt-agent-bus-mosquitto/mosquitto/) pour détecter d'éventuels autres blocages systemd
        _dexec(r'''
set -euo pipefail
python3 - <<'PY'
from pathlib import Path
conf = Path("/var/lib/mqtt-agent-bus-mosquitto/mosquitto.conf")
txt = conf.read_text(encoding="utf-8").replace("/var/lib/mqtt-agent-bus-mosquitto/mosquitto/", "/var/lib/mqtt-agent-bus-mosquitto/")
conf.write_text(txt, encoding="utf-8")
entree = Path("/var/lib/mqtt-agent-bus-mosquitto/entree.json")
entree.write_text(entree.read_text(encoding="utf-8").replace("/var/lib/mqtt-agent-bus-mosquitto/mosquitto", "/var/lib/mqtt-agent-bus-mosquitto"), encoding="utf-8")
PY
mkdir -p /etc/systemd/system/mqtt-agent-bus-mosquitto.service.d
cat >/etc/systemd/system/mqtt-agent-bus-mosquitto.service.d/essai.conf <<'EOF'
[Service]
ExecStart=
ExecStart=/usr/local/bin/mosquitto -c /var/lib/mqtt-agent-bus-mosquitto/mosquitto.conf
EOF
systemctl daemon-reload
systemctl reset-failed
for u in mqtt-agent-bus-mosquitto.service mqtt-agent-bus-entree.service mqtt-agent-bus-passerelle.service mqtt-agent-bus-inscription.service; do
    systemctl restart "$u" || true
done
''')
        fin_partage = time.monotonic() + 18.0
        attendus = (
            "/var/lib/mqtt-agent-bus-partage/documents.json",
            "/var/lib/mqtt-agent-bus-partage/ac-appareils.pem",
            "/var/lib/mqtt-agent-bus-partage/telephones.crl",
            "/var/lib/mqtt-agent-bus-partage/telephones.posee.crl",
        )
        while time.monotonic() < fin_partage:
            chk = _dexec(
                " ".join(f"test -f {f} &&" for f in attendus) + " echo OK || true",
                check=False,
            ).stdout.strip()
            if chk == "OK":
                break
            time.sleep(0.5)

        print("\n=== PHASE B : diagnostic avec binaire /usr/local/bin/mosquitto et chemins alignés ===")
        etats_b = _relever_etats()
        for e in etats_b:
            print(f"  {e['unite']:38} | {e['state']:18} | {e['result']:14} | acct={e['user_cfg']}/{e['user_ps']} | {e['journal']}")

        verif = _dexec(
            "ls -la /var/lib/mqtt-agent-bus-partage /var/lib/mqtt-agent-bus-mosquitto/mosquitto.pid 2>&1 || true",
            check=False,
        )
        print("\nPartage & PID sous systemd :")
        print(verif.stdout.strip())

        sonde_https = _dexec(
            "python3 -c \""
            "import http.client, ssl, json; "
            "ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT); ctx.minimum_version = ssl.TLSVersion.TLSv1_3; "
            "ctx.load_verify_locations(cafile='/etc/mqtt-agent-bus-inscription/appareils.crt'); "
            "c = http.client.HTTPSConnection('localhost', 8443, context=ctx, timeout=5); "
            "c.request('POST', '/v1/invitation/ouvrir', body=b'{}', headers={'Content-Type': 'application/json'}); "
            "r = c.getresponse(); print(r.status, r.read().decode())"
            "\" 2>&1 || true",
            check=False,
        )
        print("\nSonde HTTPS inscription:8443 :", sonde_https.stdout.strip())
        return 0
    finally:
        _run("docker", "rm", "-f", CONTENEUR, check=False)


if __name__ == "__main__":
    raise SystemExit(main())
