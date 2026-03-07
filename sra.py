#!/usr/bin/env python3
"""
SRA — Security Resilience Analyzer
====================================
Usage / Kullanım:
    python sra.py <project-folder>
    python sra.py C:\\my-project
    python sra.py . --language tr
    python sra.py . --language en
    python sra.py . --model mistral
    python sra.py . --no-ai
"""

import argparse
import itertools
import os
import platform
import shutil
import subprocess
import sys
import textwrap
import time
import urllib.request
from pathlib import Path

# ─── Constants ───────────────────────────────────────────────────────────────
SRA_ROOT      = Path(__file__).parent.resolve()
IS_WINDOWS    = platform.system() == "Windows"
SRA_EXE       = SRA_ROOT / "target" / "release" / ("sra.exe" if IS_WINDOWS else "sra")
OLLAMA_API    = "http://localhost:11434"
DEFAULT_MODEL = "llama3.2"

# ─── ANSI colors ─────────────────────────────────────────────────────────────
if IS_WINDOWS:
    os.system("")  # enable ANSI on Windows
RED     = "\033[91m"
GREEN   = "\033[92m"
YELLOW  = "\033[93m"
CYAN    = "\033[96m"
BLUE    = "\033[94m"
MAGENTA = "\033[95m"
BOLD    = "\033[1m"
RESET   = "\033[0m"

# ─── i18n: bilingual message tables ──────────────────────────────────────────
_MSG: dict[str, dict[str, str]] = {
    "step_rust":        {"tr": "Rust ortamı kontrol ediliyor...",            "en": "Checking Rust environment..."},
    "ok_rust":          {"tr": "Rust mevcut: {v}",                           "en": "Rust found: {v}"},
    "warn_no_rust":     {"tr": "Rust bulunamadı — rustup kuruluyor...",      "en": "Rust not found — installing rustup..."},
    "ok_rust_inst":     {"tr": "Rust kuruldu.",                              "en": "Rust installed."},
    "fail_rust":        {"tr": "Rust kurulumu başarısız. https://rustup.rs", "en": "Rust install failed. https://rustup.rs"},
    "ok_linker":        {"tr": "MSVC linker bulundu.",                       "en": "MSVC linker found."},
    "warn_no_bt":       {"tr": "Visual C++ Build Tools bulunamadı — kuruluyor...", "en": "Visual C++ Build Tools not found — installing..."},
    "ok_bt":            {"tr": "Visual C++ Build Tools kuruldu.",            "en": "Visual C++ Build Tools installed."},
    "fail_linker":      {"tr": "MSVC linker bulunamadı. https://visualstudio.microsoft.com/visual-cpp-build-tools/", "en": "MSVC linker not found. https://visualstudio.microsoft.com/visual-cpp-build-tools/"},
    "step_sra":         {"tr": "SRA binary kontrol ediliyor...",             "en": "Checking SRA binary..."},
    "ok_sra":           {"tr": "SRA binary hazır: {p}",                     "en": "SRA binary ready: {p}"},
    "warn_compile":     {"tr": "SRA derleniyor (ilk çalıştırmada ~1-2 dk sürebilir)...", "en": "Compiling SRA (first run may take ~1-2 min)..."},
    "fail_compile":     {"tr": "SRA derlenemedi. 'cargo build --release -p sra-cli' ile hatayı inceleyin.", "en": "SRA build failed. Run 'cargo build --release -p sra-cli' to see errors."},
    "step_ollama":      {"tr": "Ollama kontrol ediliyor...",                 "en": "Checking Ollama..."},
    "ok_ollama":        {"tr": "Ollama mevcut.",                             "en": "Ollama found."},
    "warn_no_ollama":   {"tr": "Ollama bulunamadı — indiriliyor...",         "en": "Ollama not found — downloading..."},
    "ok_ollama_inst":   {"tr": "Ollama kuruldu.",                            "en": "Ollama installed."},
    "fail_ollama":      {"tr": "Ollama kurulumu başarısız. https://ollama.com", "en": "Ollama install failed. https://ollama.com"},
    "ok_ollama_up":     {"tr": "Ollama zaten çalışıyor.",                    "en": "Ollama already running."},
    "warn_start":       {"tr": "Ollama servisi başlatılıyor...",             "en": "Starting Ollama service..."},
    "ok_started":       {"tr": "Ollama servisi başlatıldı.",                 "en": "Ollama service started."},
    "fail_serve":       {"tr": "Ollama 20 sn içinde yanıt vermedi. 'ollama serve' çalıştırın.", "en": "Ollama did not respond in 20 s. Run 'ollama serve' manually."},
    "step_model":       {"tr": "Model kontrol ediliyor: {m}",               "en": "Checking model: {m}"},
    "ok_model":         {"tr": "'{m}' mevcut.",                             "en": "'{m}' available."},
    "warn_pull":        {"tr": "'{m}' bulunamadı — indiriliyor...",          "en": "'{m}' not found — pulling..."},
    "fail_model":       {"tr": "'{m}' indirilemedi. Mevcut modeller:\n{l}", "en": "Failed to pull '{m}'. Available:\n{l}"},
    "dl_rustup":        {"tr": "      İndiriliyor: https://win.rustup.rs/x86_64 ...", "en": "      Downloading: https://win.rustup.rs/x86_64 ..."},
    "dl_ollama":        {"tr": "      İndiriliyor: https://ollama.com/download/OllamaSetup.exe ...", "en": "      Downloading: https://ollama.com/download/OllamaSetup.exe ..."},
    "banner_title":     {"tr": "  Analiz Başlıyor",                         "en": "  Analysis Starting"},
    "banner_project":   {"tr": "  Proje    : {p}",                          "en": "  Project  : {p}"},
    "banner_model":     {"tr": "  Model    : {m}   Dil: {l}",               "en": "  Model    : {m}   Lang: {l}"},
    "fail_project":     {"tr": "Proje klasörü bulunamadı: {p}",             "en": "Project folder not found: {p}"},
    "fail_python":      {"tr": "Python 3.8+ gerekli. Mevcut: {v}",          "en": "Python 3.8+ required. Current: {v}"},
    "ui_title":         {"tr": "SRA Canlı Terminal",                          "en": "SRA Live Terminal"},
    "ui_select_lang":   {"tr": "Dil seçin / Select language: [1] Türkçe  [2] English", "en": "Select language / Dil seçin: [1] Türkçe  [2] English"},
    "ui_menu":          {"tr": "Seçim: [1] Mevcut dizini analiz et  [2] Başka dizin analiz et  [3] Dil değiştir  [4] Model değiştir  [5] AI Aç/Kapat  [6] Ayarları göster  [0] Çıkış", "en": "Select: [1] Analyze current dir  [2] Analyze another dir  [3] Change language  [4] Change model  [5] Toggle AI  [6] Show settings  [0] Exit"},
    "ui_enter_path":    {"tr": "Analiz edilecek dizin yolunu girin",          "en": "Enter directory path to analyze"},
    "ui_invalid":       {"tr": "Geçersiz seçim, tekrar deneyin.",             "en": "Invalid selection, try again."},
    "ui_settings":      {"tr": "Ayarlar",                                     "en": "Settings"},
    "ui_model_set":     {"tr": "Model güncellendi: {m}",                      "en": "Model updated: {m}"},
    "ui_ai_on":         {"tr": "AI analizi: AÇIK",                            "en": "AI analysis: ON"},
    "ui_ai_off":        {"tr": "AI analizi: KAPALI",                          "en": "AI analysis: OFF"},
    "ui_done":          {"tr": "Analiz tamamlandı.",                          "en": "Analysis completed."},
    "ui_failed":        {"tr": "Analiz hata kodu ile bitti: {c}",             "en": "Analysis exited with error code: {c}"},
    "ui_view_last":     {"tr": "Son analiz çıktısını görüntüle",               "en": "View last analysis output"},
    "ui_no_last":       {"tr": "Henüz görüntülenecek analiz çıktısı yok.",     "en": "No analysis output available yet."},
    "ui_pager_help":    {"tr": "Komutlar: [N] sonraki  [P] önceki  [Q] çık",   "en": "Commands: [N] next  [P] previous  [Q] quit"},
    "ui_pager_page":    {"tr": "Sayfa {cur}/{total}",                         "en": "Page {cur}/{total}"},
    "ui_open_pager":    {"tr": "Çıktı sayfa sayfa görüntüleniyor...",         "en": "Opening paged output viewer..."},
}

# Resolved at parse time
_LANG = "en"
_LAST_ANALYSIS_OUTPUT = ""
_LAST_ANALYSIS_TITLE = "SRA Output"

def t(key: str, **kwargs) -> str:
    """Return the message for the current language, formatted with kwargs."""
    msg = _MSG.get(key, {}).get(_LANG, _MSG.get(key, {}).get("en", key))
    return msg.format(**kwargs) if kwargs else msg

# ─── Log helpers ─────────────────────────────────────────────────────────────
def step(key: str, **kw) -> None:
    print(f"\n{CYAN}[►]{RESET} {t(key, **kw)}")

def ok(key: str, **kw) -> None:
    print(f"    {GREEN}[✓]{RESET} {t(key, **kw)}")

def warn(key: str, **kw) -> None:
    print(f"    {YELLOW}[!]{RESET} {t(key, **kw)}")

def fail(key: str, **kw) -> None:
    print(f"\n{RED}[✗] {t(key, **kw)}{RESET}", file=sys.stderr)
    sys.exit(1)

def info(text: str) -> None:
    print(f"{BLUE}[i]{RESET} {text}")

def title(text: str) -> None:
    width = max(48, min(88, shutil.get_terminal_size((88, 24)).columns - 2))
    line = "═" * width
    print(f"\n{MAGENTA}{line}{RESET}")
    print(f"{BOLD}{MAGENTA}{text}{RESET}")
    print(f"{MAGENTA}{line}{RESET}")

# ─── Helper: run subprocess ──────────────────────────────────────────────────
def run(cmd, **kwargs):
    return subprocess.run(cmd, **kwargs)

def _resolve_lang(lang_arg: str) -> str:
    if lang_arg == "auto":
        for var in ("LANGUAGE", "LANG", "LC_ALL", "LC_MESSAGES"):
            val = os.environ.get(var, "")
            code = val[:2].lower()
            if code in ("tr", "en"):
                return code
        return "en"
    return "tr" if lang_arg.startswith("tr") else "en"

def _pulse(label: str, ticks: int = 12, delay: float = 0.06) -> None:
    frames = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"]
    for frame in itertools.islice(itertools.cycle(frames), ticks):
        print(f"\r{CYAN}{frame}{RESET} {label}", end="", flush=True)
        time.sleep(delay)
    print("\r", end="")

def _stream_process(cmd, cwd: Path) -> tuple[int, str]:
    proc = subprocess.Popen(
        cmd,
        cwd=cwd,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        encoding="utf-8",
        errors="replace",
        bufsize=1,
    )

    # Char-by-char forwarding keeps AI token streaming visible in real-time.
    assert proc.stdout is not None
    transcript: list[str] = []
    try:
        while True:
            ch = proc.stdout.read(1)
            if ch == "":
                if proc.poll() is not None:
                    break
                continue

            transcript.append(ch)
            sys.stdout.write(ch)
            if ch == "\n":
                sys.stdout.flush()
    except KeyboardInterrupt:
        try:
            proc.terminate()
        except Exception:
            pass
        return 130, "".join(transcript)

    return proc.wait(), "".join(transcript)


def _clear_screen() -> None:
    os.system("cls" if IS_WINDOWS else "clear")


def _paged_lines(text: str, page_lines: int) -> list[str]:
    width = max(60, min(120, shutil.get_terminal_size((110, 30)).columns - 4))
    lines: list[str] = []
    for raw in text.replace("\r", "").split("\n"):
        if not raw:
            lines.append("")
            continue
        wrapped = textwrap.wrap(raw, width=width, break_long_words=False, break_on_hyphens=False)
        lines.extend(wrapped or [raw])
    if not lines:
        lines = [""]
    return lines


def show_paged_output(title_text: str, text: str) -> None:
    lines = _paged_lines(text, 0)
    page_lines = max(12, shutil.get_terminal_size((110, 30)).lines - 8)
    total_pages = max(1, (len(lines) + page_lines - 1) // page_lines)

    if not sys.stdin.isatty():
        title(title_text)
        print(text)
        return

    page = 0

    while True:
        _clear_screen()
        title(title_text)
        start = page * page_lines
        end = start + page_lines
        for line in lines[start:end]:
            print(line)
        print()
        info(t("ui_pager_page", cur=page + 1, total=total_pages))
        info(t("ui_pager_help"))
        try:
            choice = input("> ").strip().lower()
        except (EOFError, KeyboardInterrupt):
            _clear_screen()
            return
        if choice in ("", "n", "next"):
            if page < total_pages - 1:
                page += 1
            continue
        if choice in ("p", "prev", "previous"):
            if page > 0:
                page -= 1
            continue
        if choice in ("q", "quit", "0"):
            _clear_screen()
            return

def _print_ui_header() -> None:
    bar = "═" * 72
    print(f"\n{BOLD}{MAGENTA}{bar}{RESET}")
    print(f"{BOLD}{MAGENTA}  {t('ui_title')}  {RESET}")
    print(f"{MAGENTA}{bar}{RESET}\n")

def _select_language_interactive(default_lang: str) -> str:
    info(t("ui_select_lang"))
    info(f"Default: {'Türkçe' if default_lang == 'tr' else 'English'}")
    while True:
        choice = input("> ").strip().lower()
        if choice == "":
            return default_lang
        if choice == "1":
            return "tr"
        if choice == "2":
            return "en"
        if choice in ("tr", "en"):
            return choice
        warn("ui_invalid")

# ─────────────────────────────────────────────────────────────────────────────
# STEP 1 — Rust / Cargo
# ─────────────────────────────────────────────────────────────────────────────
def ensure_rust() -> None:
    step("step_rust")

    cargo_bin = Path.home() / ".cargo" / "bin"
    if cargo_bin.exists():
        os.environ["PATH"] = str(cargo_bin) + os.pathsep + os.environ["PATH"]

    if shutil.which("cargo"):
        result = run(["rustc", "--version"], capture_output=True, text=True)
        ok("ok_rust", v=result.stdout.strip())
        _ensure_msvc_linker()
        return

    warn("warn_no_rust")
    if IS_WINDOWS:
        installer = Path(os.environ.get("TEMP", str(Path.home()))) / "rustup-init.exe"
        print(t("dl_rustup"), flush=True)
        urllib.request.urlretrieve("https://win.rustup.rs/x86_64", installer)
        run([str(installer), "-y", "--default-toolchain", "stable", "--profile", "minimal"])
        try:
            installer.unlink()
        except Exception:
            pass
        os.environ["PATH"] = str(cargo_bin) + os.pathsep + os.environ["PATH"]
    else:
        run(
            'curl --proto "=https" --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y',
            shell=True, check=True,
        )
        os.environ["PATH"] = str(cargo_bin) + os.pathsep + os.environ["PATH"]

    if not shutil.which("cargo"):
        fail("fail_rust")
    ok("ok_rust_inst")
    _ensure_msvc_linker()


def _ensure_msvc_linker() -> None:
    """Windows'ta MSVC link.exe yoksa Visual C++ Build Tools kur."""
    if not IS_WINDOWS:
        return

    if shutil.which("link.exe"):
        return

    # Bilinen kurulum konumlarını tara
    bases = [
        Path("C:/Program Files/Microsoft Visual Studio/2022/BuildTools/VC/Tools/MSVC"),
        Path("C:/Program Files/Microsoft Visual Studio/2022/Community/VC/Tools/MSVC"),
        Path("C:/Program Files/Microsoft Visual Studio/2022/Professional/VC/Tools/MSVC"),
        Path("C:/Program Files/Microsoft Visual Studio/2022/Enterprise/VC/Tools/MSVC"),
        Path("C:/Program Files (x86)/Microsoft Visual Studio/2022/BuildTools/VC/Tools/MSVC"),
    ]
    for base in bases:
        if not base.exists():
            continue
        toolsets = sorted(base.iterdir(), reverse=True)
        if not toolsets:
            continue
        link = toolsets[0] / "bin" / "Hostx64" / "x64" / "link.exe"
        if link.exists():
            os.environ["PATH"] = str(link.parent) + os.pathsep + os.environ["PATH"]
            ok("ok_linker")
            return

    warn("warn_no_bt")
    run(
        [
            "winget", "install",
            "--id", "Microsoft.VisualStudio.2022.BuildTools",
            "--exact", "--force",
            "--accept-package-agreements", "--accept-source-agreements",
            "--override",
            "--quiet --wait --norestart --nocache "
            "--add Microsoft.VisualStudio.Workload.VCTools --includeRecommended",
        ],
        check=False,
    )
    # Re-scan
    for base in bases:
        if not base.exists():
            continue
        toolsets = sorted(base.iterdir(), reverse=True)
        if not toolsets:
            continue
        link = toolsets[0] / "bin" / "Hostx64" / "x64" / "link.exe"
        if link.exists():
            os.environ["PATH"] = str(link.parent) + os.pathsep + os.environ["PATH"]
            ok("ok_bt")
            return

    fail("fail_linker")


# ─────────────────────────────────────────────────────────────────────────────
# STEP 2 — Build SRA binary
# ─────────────────────────────────────────────────────────────────────────────
def ensure_sra_binary() -> None:
    step("step_sra")

    if SRA_EXE.exists():
        ok("ok_sra", p=SRA_EXE)
        return

    warn("warn_compile")
    result = run(["cargo", "build", "--release", "-p", "sra-cli"], cwd=SRA_ROOT)
    if result.returncode != 0:
        fail("fail_compile")
    ok("ok_sra", p=SRA_EXE)


# ─────────────────────────────────────────────────────────────────────────────
# STEP 3 — Ollama install and start
# ─────────────────────────────────────────────────────────────────────────────
def _ollama_running() -> bool:
    try:
        urllib.request.urlopen(OLLAMA_API, timeout=3)
        return True
    except Exception:
        return False


def ensure_ollama() -> None:
    step("step_ollama")

    if IS_WINDOWS:
        ollama_dir = Path(os.environ.get("LOCALAPPDATA", "")) / "Programs" / "Ollama"
        if ollama_dir.exists():
            os.environ["PATH"] = str(ollama_dir) + os.pathsep + os.environ["PATH"]

    if not shutil.which("ollama"):
        warn("warn_no_ollama")
        if IS_WINDOWS:
            installer = Path(os.environ.get("TEMP", str(Path.home()))) / "OllamaSetup.exe"
            print(t("dl_ollama"), flush=True)
            urllib.request.urlretrieve("https://ollama.com/download/OllamaSetup.exe", installer)
            run([str(installer), "/S"], check=True)
            try:
                installer.unlink()
            except Exception:
                pass
            if ollama_dir.exists():
                os.environ["PATH"] = str(ollama_dir) + os.pathsep + os.environ["PATH"]
        else:
            run("curl -fsSL https://ollama.com/install.sh | sh", shell=True, check=True)

        if not shutil.which("ollama"):
            fail("fail_ollama")
        ok("ok_ollama_inst")
    else:
        ok("ok_ollama")

    if not _ollama_running():
        warn("warn_start")
        ollama_path = shutil.which("ollama")
        if IS_WINDOWS:
            subprocess.Popen(
                [ollama_path, "serve"],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                creationflags=subprocess.CREATE_NO_WINDOW,
            )
        else:
            subprocess.Popen(
                [ollama_path, "serve"],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            )
        for _ in range(20):
            time.sleep(1)
            if _ollama_running():
                ok("ok_started")
                return
        fail("fail_serve")
    else:
        ok("ok_ollama_up")


# ─────────────────────────────────────────────────────────────────────────────
# STEP 4 — Pull model
# ─────────────────────────────────────────────────────────────────────────────
def ensure_model(model: str) -> None:
    step("step_model", m=model)
    result = run(["ollama", "list"], capture_output=True, text=True)
    if model in result.stdout:
        ok("ok_model", m=model)
        return

    warn("warn_pull", m=model)
    result = run(["ollama", "pull", model])
    if result.returncode != 0:
        available = run(["ollama", "list"], capture_output=True, text=True).stdout
        fail("fail_model", m=model, l=available)
    ok("ok_model", m=model)


# ─────────────────────────────────────────────────────────────────────────────
# STEP 5 — Run analysis
# ─────────────────────────────────────────────────────────────────────────────
def run_analysis(project_path: Path, model: str, language: str, no_ai: bool) -> tuple[int, str]:
    width = 62
    bar = "═" * width
    print(f"\n{BOLD}{MAGENTA}{bar}{RESET}")
    print(f"{BOLD}{MAGENTA}{t('banner_title')}{RESET}")
    print(f"{MAGENTA}{t('banner_project', p=project_path)}{RESET}")
    print(f"{MAGENTA}{t('banner_model', m=model, l=language)}{RESET}")
    print(f"{BOLD}{MAGENTA}{bar}{RESET}\n")

    cmd = [
        str(SRA_EXE), "project-analyze",
        "--project-path", str(project_path),
        "--model", model,
        "--language", language,
        "--python", sys.executable,
    ]
    if no_ai:
        cmd.append("--no-ai")

    _pulse("Preparing execution stream...")
    return _stream_process(cmd, cwd=SRA_ROOT)


def run_interactive(args) -> None:
    global _LANG, _LAST_ANALYSIS_OUTPUT, _LAST_ANALYSIS_TITLE

    _print_ui_header()
    _LANG = _select_language_interactive(_resolve_lang(args.language))
    model = args.model
    no_ai = args.no_ai

    while True:
        print()
        info(t("ui_menu") + f"  [7] {t('ui_view_last')}")
        choice = input("> ").strip()

        if choice == "0":
            return
        if choice == "3":
            _LANG = _select_language_interactive(_LANG)
            continue
        if choice == "4":
            new_model = input("Model > ").strip()
            if new_model:
                model = new_model
                ok("ui_model_set", m=model)
            continue
        if choice == "5":
            no_ai = not no_ai
            ok("ui_ai_off" if no_ai else "ui_ai_on")
            continue
        if choice == "6":
            print(f"\n{BOLD}{t('ui_settings')}{RESET}")
            print(f"  project: {Path.cwd()}")
            print(f"  model  : {model}")
            print(f"  lang   : {_LANG}")
            print(f"  ai     : {'off' if no_ai else 'on'}")
            continue
        if choice == "7":
            if not _LAST_ANALYSIS_OUTPUT.strip():
                warn("ui_no_last")
                continue
            info(t("ui_open_pager"))
            show_paged_output(_LAST_ANALYSIS_TITLE, _LAST_ANALYSIS_OUTPUT)
            continue

        if choice == "1":
            project_path = Path.cwd().resolve()
        elif choice == "2":
            info(t("ui_enter_path"))
            raw_path = input("> ").strip()
            if not raw_path:
                warn("ui_invalid")
                continue
            project_path = Path(raw_path).resolve()
        else:
            warn("ui_invalid")
            continue

        if not project_path.exists():
            warn("fail_project", p=project_path)
            continue

        ensure_rust()
        ensure_sra_binary()
        if not no_ai:
            ensure_ollama()
            ensure_model(model)

        rc, transcript = run_analysis(project_path, model, _LANG, no_ai)
        _LAST_ANALYSIS_OUTPUT = transcript
        _LAST_ANALYSIS_TITLE = f"SRA Output - {project_path.name}"
        if rc == 0:
            ok("ui_done")
            info(t("ui_open_pager"))
            show_paged_output(_LAST_ANALYSIS_TITLE, _LAST_ANALYSIS_OUTPUT)
        else:
            warn("ui_failed", c=rc)


# ─────────────────────────────────────────────────────────────────────────────
# Entry point
# ─────────────────────────────────────────────────────────────────────────────
def main() -> None:
    global _LANG, _LAST_ANALYSIS_OUTPUT, _LAST_ANALYSIS_TITLE

    parser = argparse.ArgumentParser(
        prog="python sra.py",
        description=f"{BOLD}SRA — Security Resilience Analyzer{RESET}",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Examples / Örnekler:\n"
            "  python sra.py C:\\my-project\n"
            "  python sra.py .                    # scan current folder / mevcut klasörü tara\n"
            "  python sra.py . --language tr      # Turkish output / Türkçe çıktı\n"
            "  python sra.py . --language en      # English output\n"
            "  python sra.py . --model mistral    # different model / farklı model\n"
            "  python sra.py . --no-ai            # static only / sadece statik analiz\n"
        ),
    )
    parser.add_argument(
        "project",
        nargs="?",
        default=".",
        metavar="PROJECT_FOLDER",
        help="Folder to scan / Taranacak klasör (default: current)",
    )
    parser.add_argument(
        "--model",
        default=DEFAULT_MODEL,
        help=f"Ollama model (default: {DEFAULT_MODEL})",
    )
    parser.add_argument(
        "--language",
        default="auto",
        help="Output language / Çıktı dili: auto | tr | en  (default: auto)",
    )
    parser.add_argument(
        "--no-ai",
        action="store_true",
        help="Static analysis only, skip Ollama / Sadece statik analiz",
    )
    parser.add_argument(
        "--interactive",
        action="store_true",
        help="Open interactive live terminal / Etkileşimli canlı terminal aç",
    )
    parser.add_argument(
        "--pager",
        action="store_true",
        help="Show full analysis output page by page after run / Çıktıyı sayfa sayfa göster",
    )
    args = parser.parse_args()

    _LANG = _resolve_lang(args.language)

    if args.interactive or len(sys.argv) == 1:
        run_interactive(args)
        return

    project_path = Path(args.project).resolve()
    if not project_path.exists():
        fail("fail_project", p=project_path)

    if sys.version_info < (3, 8):
        fail("fail_python", v=sys.version)

    # ── Dependency checks ──
    ensure_rust()
    ensure_sra_binary()

    if not args.no_ai:
        ensure_ollama()
        ensure_model(args.model)

    # ── Analysis ──
    rc, transcript = run_analysis(project_path, args.model, _LANG, args.no_ai)
    _LAST_ANALYSIS_OUTPUT = transcript
    _LAST_ANALYSIS_TITLE = f"SRA Output - {project_path.name}"
    if args.pager and transcript.strip():
        show_paged_output(_LAST_ANALYSIS_TITLE, transcript)
    sys.exit(rc)


if __name__ == "__main__":
    main()
