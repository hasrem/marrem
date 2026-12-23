class PhishGuard:
    def analyze(self, text: str):
        t = text.lower()
        score = 0
        reasons = []
        urgent_words = ["urgent","immediately","act now","verify now","suspended","click here","reset now"]
        for w in urgent_words:
            if w in t:
                score += 25
                reasons.append(f"urgent word: {w}")
        if "http" in t or "www." in t:
            score += 20
            reasons.append("contains link")
        if len(t.split()) > 30 and "." in t and "," not in t:
            score += 15
            reasons.append("too perfect language - no natural pauses")
        if "password" in t or "bank" in t or "account" in t:
            score += 20
            reasons.append("asks for sensitive info")
        phishing = score >= 50
        return {"phishing": phishing, "score": score, "counter_action": "block_and_warn" if phishing else "allow", "reasons": reasons, "reason": f"Phishing score {score}/100 - " + (", ".join(reasons[:2]) if reasons else "clean message")}
