"""Record two narrated demo videos of the running file demo (https://localhost:18443), side by side.

    python infra/record-demo-videos.py            (system Python with Playwright + Edge; ffmpeg on PATH)

1. normal-use: two pseudonymous users enrol, verify each other's keys, upload/decrypt, share directly, share 2-of-2
   (opening refused until the second approval), delete with crypto-shredding, log out and sign in again.
2. attacker: an insider attacker tries a used invitation, a forged login as the victim, the victim's file IDs,
   requests without CSRF, a replayed session cookie, and a ciphertext tampered in storage (restored afterwards).
Each step checks the outcome; the script prints PASS/FAIL and never prints secrets.
"""
import json
from pathlib import Path
import re
import shutil
import ssl
import subprocess
import sys
import tempfile
import urllib.request

from playwright.sync_api import expect, sync_playwright

ROOT = Path(__file__).resolve().parent.parent
ORIGIN = "https://localhost:18443"
VENV = str(ROOT / ".venv/Scripts/python.exe")
OUT = ROOT / "entrega/outros/videos"
SIZE = {"width": 960, "height": 1000}
checks = []


def ok(label, condition):
    checks.append(bool(condition))
    print(("PASS " if condition else "FAIL ") + label, flush=True)


def invitation():
    out = subprocess.run([VENV, str(ROOT / "infra/file-demo.py"), "invite"], capture_output=True, text=True, check=True)
    return out.stdout.strip().splitlines()[-1].strip()


CAPTION_JS = """([text, color]) => {
  let box = document.getElementById('demo-caption')
  if (!box) { box = document.createElement('div'); box.id = 'demo-caption'; document.documentElement.append(box) }
  box.style.cssText = `position:fixed;left:0;right:0;bottom:0;z-index:99999;padding:14px 18px;font:600 19px/1.35 system-ui;
    color:#fff;background:${color};box-shadow:0 -2px 10px #0006;white-space:pre-wrap`
  box.textContent = text
}"""


def caption(page, text, color="#1f3b63", wait=2600):
    page.evaluate(CAPTION_JS, [text, color])
    page.wait_for_timeout(wait)


def status(page):
    return page.get_by_role("status").first


def click(page, name, nth=0):
    page.get_by_role("button", name=name, exact=True).nth(nth).click()


def enrol(page, code, password):
    page.goto(ORIGIN)
    page.get_by_placeholder("One-time invitation").fill(code)
    page.get_by_placeholder("New local key password (min. 12 chars)").fill(password)
    click(page, "Create pseudonymous identity")
    expect(page.get_by_text(re.compile(r"^Pseudonym: anon-"))).to_be_visible(timeout=60000)
    return page.get_by_text(re.compile(r"^Pseudonym: anon-")).inner_text().split(": ", 1)[1]


def fingerprints(page):
    text = page.get_by_test_id("own-key-fingerprints").inner_text()
    return re.search(r"RSA: (\S+); signing: (\S+)", text).groups()


def verify_contact(page, name, rsa, signing):
    page.get_by_label("Contact sharing name").fill(name)
    click(page, "Inspect contact keys")
    page.wait_for_timeout(1200)
    page.get_by_label("Expected contact RSA fingerprint").fill(rsa)
    page.get_by_label("Expected contact signing fingerprint").fill(signing)
    click(page, "Verify contact keys")
    expect(status(page)).to_contain_text("independently verified", timeout=20000)


def upload(page, picker, filename, text):
    page.get_by_label(picker).set_input_files({"name": filename, "mimeType": "text/plain", "buffer": text.encode()})


def save_download(page, action):
    with page.expect_download(timeout=60000) as info:
        action()
    path = info.value.path()
    return Path(path).read_text(encoding="utf-8", errors="replace")


def api(page, method, path, *, csrf=True, body=None):
    """fetch() from inside the page with its session cookie; returns the HTTP status."""
    return page.evaluate("""async ([method, path, csrf, body]) => {
      const client = await import('/api/client.js')
      const headers = { 'Content-Type': 'application/json' }
      if (csrf && client.getCsrfToken()) headers['X-CSRF-Token'] = client.getCsrfToken()
      const r = await fetch(path, { method, credentials: 'include', headers,
        body: body === null ? undefined : JSON.stringify(body) })
      return r.status }""", [method, path, csrf, body])


def merge(left, right, target, title):
    OUT.mkdir(parents=True, exist_ok=True)
    subprocess.run(["ffmpeg", "-y", "-loglevel", "error", "-ss", "2.5", "-i", left, "-ss", "2.5", "-i", right, "-filter_complex",
                    "[0:v]pad=iw+8:ih:0:0:color=black[l];[l][1:v]hstack=inputs=2,format=yuv420p[v]",
                    "-map", "[v]", "-c:v", "libx264", "-crf", "23", "-preset", "medium",
                    "-metadata", f"title={title}", str(target)], check=True)


def two_users(p, workdir):
    browser = p.chromium.launch(channel="msedge", headless=True)
    pages = []
    for side in ("left", "right"):
        context = browser.new_context(ignore_https_errors=True, viewport=SIZE, accept_downloads=True,
                                      record_video_dir=str(workdir / side), record_video_size=SIZE)
        page = context.new_page()
        page.on("dialog", lambda dialog: dialog.accept())
        page.goto(ORIGIN)  # captions over the app, not a blank about:blank page
        pages.append(page)
    return browser, pages


def finish(browser, pages, target, title):
    videos = [page.video for page in pages]
    for page in pages:
        page.context.close()
    browser.close()
    merge(videos[0].path(), videos[1].path(), target, title)
    print(f"video: {target.relative_to(ROOT)}")


# ---------------------------------------------------------------------------------------------------- normal use
def normal_use(p, workdir):
    browser, (a, b) = two_users(p, workdir)
    caption(a, "UTILIZADOR A — uso normal da aplicação")
    caption(b, "UTILIZADOR B — uso normal da aplicação", wait=600)

    caption(a, "1. A recebe um convite de uso único e cria uma identidade pseudónima.\n"
               "As chaves RSA-3072 e ECDSA P-256 são geradas no browser e guardadas cifradas (PBKDF2 + AES-GCM).")
    name_a = enrol(a, invitation(), "password-demo-utilizador-A")
    caption(a, f"A entrou como {name_a}. Nenhuma identidade civil foi usada.")
    caption(b, "1. B faz o mesmo com o seu próprio convite.", wait=600)
    name_b = enrol(b, invitation(), "password-demo-utilizador-B")
    caption(b, f"B entrou como {name_b}.")
    ok("A and B enrol with one-time invitations", name_a.startswith("anon-") and name_b.startswith("anon-"))

    caption(a, "2. A e B trocam as impressões digitais das chaves por um canal independente\n"
               "e confirmam-nas na app (proteção contra substituição de chaves pelo servidor).")
    fa, fb = fingerprints(a), fingerprints(b)
    verify_contact(a, name_b, *fb)
    caption(a, f"A verificou as chaves de {name_b}.", wait=1500)
    verify_contact(b, name_a, *fa)
    caption(b, f"B verificou as chaves de {name_a}.")
    ok("both contacts verified by fingerprint", True)

    caption(a, "3. A cifra um ficheiro no browser (AES-256-GCM) e envia só o texto cifrado.")
    upload(a, "File to encrypt", "relatorio-A.txt", "Relatório confidencial do utilizador A.")
    click(a, "Encrypt and upload")
    expect(status(a)).to_contain_text("Upload complete", timeout=90000)
    caption(a, "Upload concluído. Agora A descarrega e decifra: assinatura, hashes e tags GCM verificados.")
    text = save_download(a, lambda: click(a, "Decrypt and download"))
    caption(a, f"Ficheiro decifrado no browser:\n«{text}»", color="#1d6b3a")
    ok("owner upload, download and decrypt", text.startswith("Relatório confidencial"))

    caption(a, f"4. Partilha direta: A cifra a chave do ficheiro para {name_b}.")
    upload(a, "File to share directly", "nota-para-B.txt", "Nota partilhada diretamente com B.")
    a.get_by_label("Direct recipient names").fill(name_b)
    click(a, "Encrypt and share directly")
    expect(status(a)).to_contain_text("Shared directly", timeout=90000)
    caption(a, "Partilhado. O servidor guarda apenas o envelope cifrado para B.", wait=1200)
    caption(b, "4. B atualiza a lista e abre o ficheiro partilhado, sem aprovações.", wait=1200)
    click(b, "Refresh direct files")
    b.get_by_role("button", name="Open direct file").first.wait_for(timeout=20000)
    text = save_download(b, lambda: b.get_by_role("button", name="Open direct file").first.click())
    caption(b, f"B decifrou no seu browser:\n«{text}»", color="#1d6b3a")
    ok("direct sharing: B opens A's file", text.startswith("Nota partilhada"))

    caption(a, "5. Partilha coletiva 2-de-2 (Shamir): a chave só se reconstrói com as duas partes.")
    upload(a, "File to share collectively", "ata-conjunta.txt", "Ata conjunta: só abre com A e B.")
    a.get_by_label("Participant names").fill(name_b)
    a.get_by_label("Threshold k").fill("2")
    click(a, "Encrypt and share with threshold")
    expect(status(a)).to_contain_text("Shared 2-of-2", timeout=90000)
    a.get_by_role("button", name="Request opening").first.click()
    expect(status(a)).to_contain_text("Opening requested", timeout=30000)
    caption(a, "A pediu a abertura e enviou a sua parte. Tenta abrir já…", wait=1500)
    a.get_by_role("button", name="Open", exact=True).first.click()
    expect(status(a)).to_contain_text("Only 1 of 2", timeout=20000)
    caption(a, "RECUSADO: só 1 de 2 partes — a chave não pode ser reconstruída.", color="#8a1c1c")
    ok("threshold opening refused with one share", True)

    caption(b, "B vê o pedido de A e aprova: reencripta a sua parte para a chave efémera de A.", wait=1200)
    b.get_by_role("button", name="Refresh", exact=True).nth(1).click()
    b.get_by_role("button", name="Approve: forward my share").first.click()
    expect(status(b)).to_contain_text("re-encrypted", timeout=30000)
    caption(b, "Aprovação assinada e enviada.")
    text = save_download(a, lambda: a.get_by_role("button", name="Open", exact=True).first.click())
    caption(a, f"Chave reconstruída no browser com 2 partes:\n«{text}»", color="#1d6b3a")
    ok("threshold opening after the second approval", text.startswith("Ata conjunta"))

    caption(a, "6. A apaga o ficheiro: pedido assinado e a chave KMS do ficheiro é destruída (crypto-shredding).")
    a.get_by_role("button", name="Delete (crypto-shredding)").first.click()
    expect(status(a)).to_contain_text("Signed deletion accepted", timeout=30000)
    caption(a, "Eliminação assinada aceite: sem chave, o texto cifrado fica ilegível.", color="#1d6b3a")
    ok("signed deletion accepted", True)

    caption(a, "7. A termina a sessão e volta a entrar por desafio-resposta ECDSA (sem password no servidor).")
    click(a, "Log out")
    a.get_by_placeholder("Local key password").fill("password-demo-utilizador-A")
    click(a, "Sign in with signature")
    expect(a.get_by_text(f"Pseudonym: {name_a}")).to_be_visible(timeout=60000)
    caption(a, f"Sessão reaberta como {name_a}. Fim do uso normal.", color="#1d6b3a", wait=3000)
    ok("sign in again by signature", True)
    finish(browser, [a, b], OUT / "01-uso-normal.mp4", "Uso normal")


# ---------------------------------------------------------------------------------------------------- attacker
def tamper(file_id, restore=None):
    """Flip one ciphertext byte directly in MinIO (root credentials) or put the original bytes back."""
    code = f"""
import json, sys
sys.path.insert(0, 'backend')
from app.storage import create_s3_client
creds = json.load(open('secrets/file-demo/credentials.json'))
s3 = create_s3_client(endpoint='https://localhost:19090', access_key='file-demo-root', secret_key=creds['minio_root'],
                      ca_bundle='secrets/file-demo/tls/ca.pem')
key = 'files/{file_id}/1/content.bin'
data = s3.get_object(Bucket='cloud-ciphertext', Key=key)['Body'].read()
if {restore is not None}:
    s3.put_object(Bucket='cloud-ciphertext', Key=key, Body=open(sys.argv[1], 'rb').read())
else:
    open(sys.argv[1], 'wb').write(data)
    s3.put_object(Bucket='cloud-ciphertext', Key=key, Body=data[:len(data) // 2] + bytes([data[len(data) // 2] ^ 1]) + data[len(data) // 2 + 1:])
print('ok')
"""
    return subprocess.run([VENV, "-c", code, restore or TAMPER_BACKUP], cwd=ROOT, capture_output=True, text=True)


TAMPER_BACKUP = str(Path(tempfile.gettempdir()) / "demo-ciphertext-backup.bin")


def attacker(p, workdir):
    browser, (c, v) = two_users(p, workdir)
    red = "#8a1c1c"
    caption(c, "ATACANTE — tenta entrar na app e chegar aos dados da vítima", color=red)
    caption(v, "VÍTIMA — utilizadora normal", wait=600)

    caption(v, "A vítima cria a sua identidade e guarda um ficheiro cifrado.", wait=600)
    victim_code = invitation()
    name_v = enrol(v, victim_code, "password-demo-vitima-123")
    upload(v, "File to encrypt", "segredo.txt", "Segredo da vítima.")
    click(v, "Encrypt and upload")
    expect(status(v)).to_contain_text("Upload complete", timeout=90000)
    file_id = v.locator(".file_row .label").first.inner_text().strip()
    caption(v, f"{name_v} guardou segredo.txt (ID {file_id[:8]}…).")

    caption(c, "Ataque 1: reutilizar o convite já usado pela vítima (p.ex. intercetado).", color=red)
    c.goto(ORIGIN)
    c.get_by_placeholder("One-time invitation").fill(victim_code)
    c.get_by_placeholder("New local key password (min. 12 chars)").fill("password-atacante-123")
    click(c, "Create pseudonymous identity")
    c.wait_for_timeout(2500)
    refused = not c.get_by_text(re.compile(r"^Pseudonym: ")).is_visible()
    caption(c, f"RECUSADO: o convite é de uso único.\n{status(c).inner_text()[:160]}", color=red)
    ok("used invitation refused", refused)

    caption(c, "O atacante obtém um convite próprio: é um utilizador interno legítimo, mas malicioso.", color=red)
    name_c = enrol(c, invitation(), "password-atacante-123")
    caption(c, f"Atacante autenticado como {name_c}.", color=red)

    caption(c, f"Ataque 2: fazer-se passar por {name_v} — pede um desafio de login\n"
               "e responde com uma assinatura forjada (não tem a chave privada da vítima).", color=red)
    login = c.evaluate("""async (pseudonym) => {
      const r = await fetch('/auth/anonymous/challenge', { method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ pseudonym }) })
      const challenge = await r.json().catch(() => ({}))
      const proof = btoa(String.fromCharCode(...crypto.getRandomValues(new Uint8Array(64)))).replace(/[+]/g, '-').replace(/[/]/g, '_').replace(/=+$/, '')
      const l = await fetch('/auth/anonymous/login', { method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ challenge_id: challenge.challenge_id, proof }) })
      return [r.status, l.status] }""", name_v)
    caption(c, f"Desafio: HTTP {login[0]}  →  login com assinatura forjada: HTTP {login[1]}\nRECUSADO.", color=red)
    ok(f"forged login as the victim refused (HTTP {login[1]})", login[1] in (400, 401, 403))

    caption(c, f"Ataque 3: aceder diretamente ao ficheiro da vítima pelo ID {file_id[:8]}…", color=red)
    results = {
        "GET /files/{id} (chave cifrada + manifesto)": api(c, "GET", f"/files/{file_id}"),
        "GET /files/{id}/content (texto cifrado)": api(c, "GET", f"/files/{file_id}/content"),
        "GET /shared-files/{id}/metadata": api(c, "GET", f"/shared-files/{file_id}/metadata"),
        "POST /files/{id}/deletion (apagar)": api(c, "POST", f"/files/{file_id}/deletion", body={}),
    }
    caption(c, "\n".join(f"{k}: HTTP {s}" for k, s in results.items()) + "\nTUDO RECUSADO (controlo de acesso por dono).",
            color=red, wait=4000)
    ok(f"victim's file refused to the attacker {list(results.values())}", all(s in (403, 404, 422) for s in results.values()))

    caption(c, "Ataque 4: pedido de escrita sem token CSRF (como faria um site malicioso).", color=red)
    no_csrf = api(c, "POST", "/files", csrf=False, body={})
    caption(c, f"POST /files sem X-CSRF-Token: HTTP {no_csrf}\nRECUSADO.", color=red)
    ok(f"write without CSRF refused (HTTP {no_csrf})", no_csrf == 403)

    caption(c, "Ataque 5: roubar o cookie de sessão e reutilizá-lo depois do logout.", color=red)
    cookies = "; ".join(f"{k['name']}={k['value']}" for k in c.context.cookies(ORIGIN))
    context = ssl._create_unverified_context()  # local demo certificate

    def replay():
        request = urllib.request.Request(ORIGIN + "/auth/session", headers={"Cookie": cookies})
        try:
            return urllib.request.urlopen(request, context=context, timeout=15).status
        except urllib.error.HTTPError as error:
            return error.code
    before = replay()
    click(c, "Log out")
    c.wait_for_timeout(1500)
    after = replay()
    caption(c, f"Cookie copiado, antes do logout: HTTP {before}\nMesmo cookie depois do logout: HTTP {after}\n"
               "RECUSADO: a sessão é revogada no servidor.", color=red, wait=3500)
    ok(f"stolen cookie replay after logout refused ({before} -> {after})", before == 200 and after == 401)

    caption(c, "Ataque 6: com acesso ao armazenamento (MinIO), altera 1 bit do texto cifrado da vítima.", color=red)
    result = tamper(file_id)
    ok("ciphertext altered in storage", result.returncode == 0)
    if result.returncode:
        print(result.stderr.strip().splitlines()[-1])
    caption(c, "Byte alterado em cloud-ciphertext/files/…/content.bin.", color=red, wait=1200)
    caption(v, "A vítima tenta descarregar o ficheiro…", wait=1200)
    click(v, "Decrypt and download")
    v.wait_for_timeout(4000)
    message = status(v).inner_text()
    caption(v, f"RECUSADO: o SHA-256 do texto cifrado já não confere com o manifesto assinado;\n"
               f"o ficheiro alterado não é entregue (o browser verificaria ainda a tag AES-GCM).\n«{message[:160]}»", color=red, wait=3500)
    ok(f"tampered ciphertext refused by the victim's browser: {message[:80]}", "verified" not in message)

    restored = tamper(file_id, restore=TAMPER_BACKUP)
    text = save_download(v, lambda: click(v, "Decrypt and download"))
    caption(v, f"Original reposto (para a demo): decifra de novo.\n«{text}»", color="#1d6b3a")
    ok("original ciphertext restored and decrypts again", restored.returncode == 0 and text.startswith("Segredo"))

    caption(c, "Resultado: nenhum ataque obteve o conteúdo nem alterou dados sem ser detetado.", color="#1d6b3a", wait=3500)
    finish(browser, [c, v], OUT / "02-ataques.mp4", "Atacante")


if __name__ == "__main__":
    if not shutil.which("ffmpeg"):
        sys.exit("ffmpeg not found")
    work = Path(tempfile.mkdtemp(prefix="demo-videos-"))
    which = sys.argv[1:] or ["normal", "attacker"]
    with sync_playwright() as p:
        if "normal" in which:
            normal_use(p, work / "normal")
        if "attacker" in which:
            attacker(p, work / "attacker")
    print(f"\nVIDEOS RESULT: {sum(checks)}/{len(checks)} checks passed")
