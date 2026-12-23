class VoiceGuard:
    def analyze(self, perfection_score: float, has_breathing: bool, has_background_noise: bool, urgent_request: bool):
        risk = 0
        reasons = []
        if perfection_score > 0.95:
            risk += 40; reasons.append('Voice TOO perfect - real human never 95%+ perfect')
        if not has_breathing:
            risk += 30; reasons.append('No breathing pauses - AI does not breathe')
        if not has_background_noise:
            risk += 15; reasons.append('No background noise - studio clean = suspicious')
        if urgent_request:
            risk += 15; reasons.append('Urgent money request - classic deepfake pattern')
        is_fake = risk >= 70
        return {"is_fake": is_fake, "risk_score": risk, "reasons": reasons, "counter_action": "challenge_and_verify" if is_fake else "allow", "challenge": "Ask for secret family word + call back on known number" if is_fake else None}
