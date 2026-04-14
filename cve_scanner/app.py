"""
CVE Code Vulnerability Scanner
Backend: Flask + TF-IDF vectorizer (.pkl) + heuristic classifier
"""
import os, re, json, warnings, pickle, math
warnings.filterwarnings("ignore")

import numpy as np
from flask import Flask, request, jsonify, send_from_directory

# ─── Load vectorizer ────────────────────────────────────────────────────────
PKL_PATH = os.path.join(os.path.dirname(__file__), "tfidf.pkl")
with open(PKL_PATH, "rb") as f:
    TFIDF = pickle.load(f)

FEATURES = TFIDF.get_feature_names_out()
IDF      = TFIDF.idf_

# ─── Feature index maps ─────────────────────────────────────────────────────
VULN_PATTERNS = [
    "strcpy","strcat","sprintf","gets","scanf","memcpy","memmove",
    "buffer","overflow","overrun","heapoverflow","stack",
    "system","exec","popen","shell","eval","inject",
    "sql","mysql","sqlite","xss","csrf","rce","lfi","rfi","xxe","ssti",
    "malloc","free","heap","unsafe","exploit","attack","vulnerability",
    "password","hardcoded","cleartext","plaintext",
    "md5","sha1","des","ecb","weak","insecure","dangerous","untrusted",
    "getparameter","request param","cookie","deserializ","serializ",
    "upload","path traversal","include","redirect","open redirect",
    "exec_cmd","sql_query","sqlescape","bufferinfo",
    "user_input","code_eval","auth_token",
]
SAFE_PATTERNS = [
    "hmac","sha256","sha512","aes","bcrypt","argon2","scrypt","pbkdf2",
    "parameterized","prepared","sanitize","validate","escape",
    "encode","whitelist","allowlist","restrict","bound check","verify",
    "authenticate","authorize","csrf_token","nonce",
    "strncpy","strlcpy","snprintf","vsnprintf","safe_copy","safe_sql",
    "compare_digest","constant_time","trusted","approved",
    "safe_func","strong_crypto","safe_cmp",
]

VULN_FEAT_IDX  = {i for i,f in enumerate(FEATURES) if any(p in f for p in VULN_PATTERNS)}
SAFE_FEAT_IDX  = {i for i,f in enumerate(FEATURES) if any(p in f for p in SAFE_PATTERNS)}

# Language-specific risk multipliers
LANG_RISK = {
    "c": 1.4, "cpp": 1.35, "c++": 1.35,
    "php": 1.3, "java": 1.1, "javascript": 1.15, "js": 1.15,
    "python": 1.0, "py": 1.0,
    "ruby": 1.05, "go": 0.95, "rust": 0.85,
    "html": 1.1, "h": 1.2, "sh": 1.25, "bash": 1.25,
}

# ─── Security feature extractor ─────────────────────────────────────────────
SEC_RULES = [
    ("unsafe_buffer_ops",  r"strcpy|strcat|sprintf|gets|scanf|memcpy(?!\s*_s)"),
    ("command_injection",  r"\bsystem\b|\bexec\b|popen|shell_exec|\beval\b"),
    ("sql_injection",      r"mysql_query|sqlite3_exec|executeQuery|createStatement|Statement\s*="),
    ("hardcoded_secret",   r'(?:password|passwd|secret|api_key)\s*=\s*["\'][^"\']{3,}'),
    ("weak_crypto",        r"\bmd5\b|\bsha1\b|\bDES\b|\bECB\b|RC4|base64_decode"),
    ("user_input_raw",     r"\$_GET|\$_POST|\$_REQUEST|getParameter|argv\[|request\.args"),
    ("path_traversal",     r"\.\./|\.\.\\|path\.join.*user|include.*\$|require.*\$"),
    ("unvalidated_redirect", r"sendRedirect|header.*Location|window\.location\s*="),
    ("memory_issues",      r"malloc\s*\(|free\s*\(|new\s+\w+\[|delete\s*\["),
    ("deserialization",    r"unserialize|readObject|pickle\.loads|yaml\.load(?!_all)"),
    ("xxe_ssti",           r"DocumentBuilderFactory|XMLInputFactory|render_template_string|jinja2\.Template"),
    ("safe_crypto",        r"AES|SHA256|SHA512|bcrypt|argon2|scrypt|PBKDF2"),
    ("safe_input_handling",r"parameterized|PreparedStatement|cursor\.execute\(.*%s|sanitize|htmlspecialchars|escape"),
    ("bounds_checking",    r"strncpy|strlcpy|snprintf|bounds|validate|is_valid"),
    ("auth_controls",      r"hmac|compare_digest|constant_time|csrf_token|verify_token"),
]

def tokenize_code(code: str) -> str:
    """Security-aware tokenizer preserving semantic tokens."""
    SEC_SUBS = [
        (r"strcpy|strcat|sprintf|gets|scanf",          " unsafe_copy "),
        (r"\bsystem\b|\bexec\b|popen|shell_exec",      " exec_cmd "),
        (r"\beval\b|preg_replace.*\/e",                " code_eval "),
        (r"\$_GET|\$_POST|\$_REQUEST|\$_COOKIE",       " user_input "),
        (r"getParameter|getHeader|readLine",           " user_input "),
        (r"mysql_query|sqlite3_exec|executeQuery",     " sql_query "),
        (r"PreparedStatement|parameterized|cursor\.execute", " safe_sql "),
        (r"\bmd5\b|\bsha1\b|\bDES\b|\bECB\b",         " weak_crypto "),
        (r"\bAES\b|SHA256|SHA512|bcrypt|argon2",       " strong_crypto "),
        (r"hmac|compare_digest|constant_time",         " safe_cmp "),
        (r"strncpy|strlcpy|snprintf|vsnprintf",        " safe_copy "),
        (r"malloc|calloc|realloc",                     " mem_alloc "),
        (r"password|passwd|secret",                    " auth_token "),
    ]
    for pattern, tag in SEC_SUBS:
        code = re.sub(pattern, tag, code, flags=re.IGNORECASE)
    code = re.sub(r"//.*?\n|/\*.*?\*/", " ", code, flags=re.DOTALL)
    code = re.sub(r"#.*?\n", " ", code)
    code = re.sub(r"[^\w\s]", " ", code)
    code = re.sub(r"\s+", " ", code)
    return code.strip().lower()

def extract_sec_features(raw_code: str) -> dict:
    feats = {}
    for name, pattern in SEC_RULES:
        matches = re.findall(pattern, raw_code, re.IGNORECASE)
        feats[name] = len(matches)
    feats["code_length"]     = len(raw_code)
    feats["token_count"]     = len(raw_code.split())
    feats["unique_tokens"]   = len(set(raw_code.split()))
    feats["special_chars"]   = sum(c in "{}();[]<>*&" for c in raw_code)
    feats["string_literals"] = len(re.findall(r'"[^"]*"|\'[^\']*\'', raw_code))
    feats["numeric_literals"] = len(re.findall(r'\b\d+\b', raw_code))
    feats["comment_ratio"]   = round(
        len(re.findall(r"//|/\*|\*|#", raw_code)) / max(len(raw_code.split()), 1), 3
    )
    return feats

def classify(raw_code: str, language: str) -> dict:
    """Full classification pipeline."""
    lang  = language.strip().lower()
    clean = tokenize_code(raw_code)
    vec   = TFIDF.transform([clean])
    arr   = vec.toarray()[0]

    # ── Compute scores from TF-IDF feature activations ──────────────────────
    vuln_score = float(sum(arr[i] for i in VULN_FEAT_IDX if arr[i] > 0))
    safe_score = float(sum(arr[i] for i in SAFE_FEAT_IDX if arr[i] > 0))

    # ── Security feature heuristics ─────────────────────────────────────────
    sec = extract_sec_features(raw_code)
    heuristic_vuln = (
        sec["unsafe_buffer_ops"] * 0.20 +
        sec["command_injection"]  * 0.25 +
        sec["sql_injection"]      * 0.20 +
        sec["hardcoded_secret"]   * 0.22 +
        sec["weak_crypto"]        * 0.15 +
        sec["user_input_raw"]     * 0.12 +
        sec["path_traversal"]     * 0.18 +
        sec["memory_issues"]      * 0.10 +
        sec["deserialization"]    * 0.20 +
        sec["xxe_ssti"]           * 0.22 +
        sec["unvalidated_redirect"] * 0.10
    )
    heuristic_safe = (
        sec["safe_crypto"]          * 0.18 +
        sec["safe_input_handling"]  * 0.20 +
        sec["bounds_checking"]      * 0.12 +
        sec["auth_controls"]        * 0.15
    )

    # ── Combined score ───────────────────────────────────────────────────────
    lang_mult   = LANG_RISK.get(lang, 1.0)
    raw_danger  = (vuln_score * 1.5 + heuristic_vuln * 2.0) * lang_mult
    raw_safety  = (safe_score * 1.5 + heuristic_safe * 2.0)

    # Normalise to 0-100 risk score using sigmoid-like
    net = raw_danger - raw_safety
    risk_score = int(round(100 / (1 + math.exp(-net * 0.8))))

    label      = "vulnerable" if risk_score >= 50 else "safe"
    confidence = abs(risk_score - 50) * 2  # 0-100

    # ── Top contributing features ────────────────────────────────────────────
    nonzero_idx = np.where(arr > 0)[0]
    top_all     = sorted(nonzero_idx, key=lambda i: arr[i] * IDF[i], reverse=True)[:20]
    top_features = [
        {
            "token":  FEATURES[i],
            "tfidf":  round(float(arr[i]), 4),
            "idf":    round(float(IDF[i]), 3),
            "signal": "vuln" if i in VULN_FEAT_IDX else ("safe" if i in SAFE_FEAT_IDX else "neutral"),
        }
        for i in top_all
    ]

    # ── Vulnerability category breakdown ────────────────────────────────────
    categories = []
    if sec["unsafe_buffer_ops"]:
        categories.append({"name": "Buffer Overflow", "severity": "CRITICAL",
                            "count": sec["unsafe_buffer_ops"], "icon": "💥"})
    if sec["command_injection"]:
        categories.append({"name": "Command Injection", "severity": "CRITICAL",
                            "count": sec["command_injection"], "icon": "⚡"})
    if sec["sql_injection"]:
        categories.append({"name": "SQL Injection", "severity": "HIGH",
                            "count": sec["sql_injection"], "icon": "🗄"})
    if sec["hardcoded_secret"]:
        categories.append({"name": "Hardcoded Credentials", "severity": "HIGH",
                            "count": sec["hardcoded_secret"], "icon": "🔑"})
    if sec["weak_crypto"]:
        categories.append({"name": "Weak Cryptography", "severity": "MEDIUM",
                            "count": sec["weak_crypto"], "icon": "🔓"})
    if sec["user_input_raw"]:
        categories.append({"name": "Unvalidated Input", "severity": "MEDIUM",
                            "count": sec["user_input_raw"], "icon": "📥"})
    if sec["path_traversal"]:
        categories.append({"name": "Path Traversal", "severity": "HIGH",
                            "count": sec["path_traversal"], "icon": "📁"})
    if sec["memory_issues"]:
        categories.append({"name": "Memory Management", "severity": "MEDIUM",
                            "count": sec["memory_issues"], "icon": "🧠"})
    if sec["deserialization"]:
        categories.append({"name": "Unsafe Deserialization", "severity": "CRITICAL",
                            "count": sec["deserialization"], "icon": "📦"})
    if sec["xxe_ssti"]:
        categories.append({"name": "XXE / SSTI", "severity": "CRITICAL",
                            "count": sec["xxe_ssti"], "icon": "🕳"})
    if sec["unvalidated_redirect"]:
        categories.append({"name": "Open Redirect", "severity": "LOW",
                            "count": sec["unvalidated_redirect"], "icon": "↪"})

    safe_indicators = []
    if sec["safe_crypto"]:
        safe_indicators.append({"name": "Strong Cryptography", "count": sec["safe_crypto"], "icon": "🔒"})
    if sec["safe_input_handling"]:
        safe_indicators.append({"name": "Input Sanitization", "count": sec["safe_input_handling"], "icon": "✅"})
    if sec["bounds_checking"]:
        safe_indicators.append({"name": "Bounds Checking", "count": sec["bounds_checking"], "icon": "🛡"})
    if sec["auth_controls"]:
        safe_indicators.append({"name": "Auth Controls", "count": sec["auth_controls"], "icon": "🔐"})

    return {
        "label":           label,
        "risk_score":      risk_score,
        "confidence":      round(confidence, 1),
        "vuln_tfidf":      round(vuln_score, 4),
        "safe_tfidf":      round(safe_score, 4),
        "language":        lang if lang else "unknown",
        "lang_multiplier": lang_mult,
        "sec_features":    sec,
        "top_features":    top_features,
        "categories":      categories,
        "safe_indicators": safe_indicators,
        "token_count":     len(clean.split()),
        "feature_dim":     int(vec.shape[1]),
        "nonzero_features": int(len(nonzero_idx)),
    }

# ─── Flask App ───────────────────────────────────────────────────────────────
app = Flask(__name__, static_folder="static")

@app.route("/")
def index():
    return send_from_directory("static", "index.html")

@app.route("/analyze", methods=["POST"])
def analyze():
    data = request.get_json(silent=True) or {}
    code = data.get("code", "").strip()
    lang = data.get("language", "").strip()
    if not code:
        return jsonify({"error": "No code provided"}), 400
    if len(code) > 50_000:
        return jsonify({"error": "Code too large (max 50 000 chars)"}), 400
    try:
        result = classify(code, lang)
        return jsonify(result)
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route("/health")
def health():
    return jsonify({"status": "ok", "features": int(len(FEATURES))})

if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    app.run(host="0.0.0.0", port=port, debug=False)
