# SENTINEL · CVE Code Intelligence Scanner

Paste source code + select language → instant vulnerability analysis powered by your TF-IDF model.

## Features
- **TF-IDF Vectorizer** (4 000-dim, bigrams) from your trained `.pkl`  
- **15 security heuristics** (buffer overflow, SQL injection, weak crypto, etc.)
- **Language-aware risk multiplier** (C/PHP = higher risk baseline)
- **Attack Surface Radar** chart, feature activation table, confidence score
- Fully animated dark UI — works on all device sizes

## Run Locally
```bash
pip install -r requirements.txt
python app.py          # → http://localhost:5000
```

## Deploy to Render (free tier)
1. Push folder to GitHub
2. Render.com → **New Web Service** → connect repo
3. `render.yaml` auto-configures everything
4. Upload is done ✓

## CSV Input Format
The `/analyze` endpoint accepts JSON:
```json
{ "code": "<your source code>", "language": "java" }
```

## File Structure
```
sentinel/
├── app.py            ← Flask backend
├── tfidf.pkl         ← Your trained TF-IDF vectorizer
├── static/
│   └── index.html    ← Full frontend (no framework)
├── requirements.txt
├── render.yaml
└── Procfile
```
