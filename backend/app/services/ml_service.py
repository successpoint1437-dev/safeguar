import json
import math
import os
import re
from collections import Counter
from urllib.parse import urlparse
from app.config import SAVED_MODELS_DIR

STOPWORDS = {
    "a", "an", "and", "are", "as", "at", "be", "by", "for", "from", "has", "he",
    "in", "is", "it", "its", "of", "on", "that", "the", "to", "was", "were",
    "will", "with", "this", "these", "those", "you", "your", "i", "we", "our"
}
CREDENTIAL_RE = re.compile(r"\b(otp|pin|cvv|ssn|seed phrase|recovery phrase|password|gift card|wire transfer)\b", re.I)
URGENCY_RE = re.compile(r"\b(urgent|immediately|suspended|arrest|warrant|disconnected|24 hours|final notice)\b", re.I)


def redact_sensitive(text: str, max_len: int = 220) -> str:
    cleaned = re.sub(r"\b(?:\d[ -]*?){13,16}\b", "[CARD-REDACTED]", text)
    cleaned = re.sub(r"\b\d{4,8}\b", "[NUM-REDACTED]", cleaned)
    cleaned = re.sub(r"\s+", " ", cleaned).strip()
    return cleaned[:max_len] + ("..." if len(cleaned) > max_len else "")


def tokenize(text: str):
    cleaned = text.lower()
    cleaned = re.sub(r"https?://\S+|www\.\S+", " url_token ", cleaned)
    cleaned = re.sub(r"\b\d{4,}\b", " num_token ", cleaned)
    tokens = [t for t in re.findall(r"[a-z0-9_]{2,}", cleaned) if t not in STOPWORDS]
    bigrams = [f"{tokens[i]}_{tokens[i+1]}" for i in range(len(tokens) - 1)]
    return tokens + bigrams


def sigmoid(z: float) -> float:
    return 1.0 / (1.0 + math.exp(-z)) if z >= 0 else math.exp(z) / (1.0 + math.exp(z))


class BackendMlService:
    def __init__(self):
        self.models = {}
        for key, fname in [
            ("sms", "sms_model.json"),
            ("url", "url_model.json"),
            ("email", "email_model.json"),
            ("call", "transcript_model.json"),
        ]:
            path = os.path.join(SAVED_MODELS_DIR, fname)
            if os.path.exists(path):
                with open(path, "r", encoding="utf-8") as f:
                    self.models[key] = json.load(f)

    def _vectorize(self, text: str, model: dict):
        vocab = {tok: i for i, tok in enumerate(model["vocab"])}
        idf = model["idf"]
        counts = Counter(t for t in tokenize(text) if t in vocab)
        vec = {}
        norm_sq = 0.0
        for tok, cnt in counts.items():
            idx = vocab[tok]
            w = (1.0 + math.log(cnt)) * idf[idx]
            vec[idx] = w
            norm_sq += w * w
        if norm_sq > 0:
            inv = 1.0 / math.sqrt(norm_sq)
            for idx in vec:
                vec[idx] *= inv
        return vec

    def _classify_risk(self, score: float, corroboration: int):
        if score >= 0.76 and corroboration >= 1:
            return "CONFIRMED THREAT"
        if score >= 0.62:
            return "HIGH RISK"
        if score >= 0.42:
            return "UNCERTAIN"
        return "LOWER RISK"

    def predict_sms(self, text: str):
        m = self.models["sms"]
        vec = self._vectorize(text, m)
        z = m["bias"] + sum(m["weights"][i] * v for i, v in vec.items())
        prob = sigmoid(z)
        corroboration = int(bool(CREDENTIAL_RE.search(text))) + int(bool(URGENCY_RE.search(text)))
        risk = self._classify_risk(prob, corroboration)
        return {
            "module": "SMS",
            "prediction": "Likely Scam SMS" if prob >= 0.5 else "Likely Legitimate SMS",
            "risk_category": risk,
            "calibrated_score": round(prob, 4),
            "model_version": m["modelVersion"],
            "indicators": ["Evaluated by TF-IDF + Logistic Regression pipeline"],
            "recommendations": ["Do not share OTPs or click unverified links." if prob >= 0.42 else "No threat markers detected."],
        }

    def predict_email(self, subject: str, body: str):
        m = self.models["email"]
        combined = f"{subject} {body}".strip()
        vec = self._vectorize(combined, m)
        lp_pos = m["logPriorPos"] + sum(v * 3.0 * m["logLikPos"][i] for i, v in vec.items())
        lp_neg = m["logPriorNeg"] + sum(v * 3.0 * m["logLikNeg"][i] for i, v in vec.items())
        mx = max(lp_pos, lp_neg)
        p_pos = math.exp(lp_pos - mx)
        p_neg = math.exp(lp_neg - mx)
        prob = p_pos / (p_pos + p_neg)
        corroboration = int(bool(CREDENTIAL_RE.search(combined))) + int(bool(URGENCY_RE.search(combined)))
        risk = self._classify_risk(prob, corroboration)
        return {
            "module": "EMAIL",
            "prediction": "Likely Phishing Email" if prob >= 0.5 else "Likely Legitimate Email",
            "risk_category": risk,
            "calibrated_score": round(prob, 4),
            "model_version": m["modelVersion"],
            "indicators": ["Evaluated by TF-IDF + Multinomial Naive Bayes pipeline"],
            "recommendations": ["Verify sender domain before opening attachments or links."],
        }

    def predict_call_transcript(self, transcript: str):
        m = self.models["call"]
        vec = self._vectorize(transcript, m)
        z = m["bias"] + sum(m["weights"][i] * v for i, v in vec.items())
        prob = sigmoid(z)
        corroboration = int(bool(CREDENTIAL_RE.search(transcript))) + int(bool(URGENCY_RE.search(transcript)))
        risk = self._classify_risk(prob, corroboration)
        return {
            "module": "CALL_TRANSCRIPT",
            "prediction": "Likely Scam Call Script" if prob >= 0.5 else "Likely Legitimate Conversation",
            "risk_category": risk,
            "calibrated_score": round(prob, 4),
            "model_version": m["modelVersion"],
            "indicators": ["Evaluated by Call Transcript TF-IDF + Logistic Regression pipeline"],
            "recommendations": ["Never install remote-access tools or pay fines via gift cards."],
        }

    def predict_url(self, raw_url: str):
        m = self.models["url"]
        u = raw_url.strip()
        if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", u):
            u = "http://" + u
        parsed = urlparse(u)
        host = (parsed.hostname or "").lower()
        path_q = (parsed.path or "") + ("?" + parsed.query if parsed.query else "")
        is_ip = 1.0 if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", host) else 0.0
        parts = [p for p in host.split(".") if p]
        subdomains = float(max(0, len(parts) - 2)) if is_ip == 0.0 else 0.0
        tld = parts[-1] if parts else ""
        susp_tld = 1.0 if tld in set(m["suspiciousTlds"]) else 0.0
        tok_hits = float(sum(1 for t in m["suspiciousTokens"] if t in u.lower()))
        counts = Counter(host)
        ent = -sum((c / len(host)) * math.log2(c / len(host)) for c in counts.values()) if host else 0.0
        feats = [
            float(len(u)), float(len(host)), float(len(path_q)),
            float(u.count(".")), float(u.count("-")), float(u.count("_")),
            float(u.count("/")), float(sum(ch.isdigit() for ch in u)),
            1.0 if "@" in u else 0.0, is_ip,
            1.0 if parsed.scheme.lower() == "https" else 0.0,
            subdomains, susp_tld, tok_hits,
            1.0 if "//" in (parsed.path or "") else 0.0, ent,
        ]
        probs = []
        for tree in m["trees"]:
            node = tree
            while not node["leaf"]:
                node = node["left"] if feats[node["featureIndex"]] <= node["threshold"] else node["right"]
            probs.append(node["prob"])
        prob = sum(probs) / len(probs)
        corroboration = int(is_ip) + int(susp_tld) + int(tok_hits >= 2)
        risk = self._classify_risk(prob, corroboration)
        return {
            "module": "URL",
            "prediction": "Likely Phishing URL" if prob >= 0.5 else "Likely Benign URL",
            "risk_category": risk,
            "calibrated_score": round(prob, 4),
            "model_version": m["modelVersion"],
            "indicators": [f"Random Forest evaluated {len(feats)} structural URL features"],
            "recommendations": ["Do not proceed to high-risk unverified domains."],
        }


ml_service = BackendMlService()
