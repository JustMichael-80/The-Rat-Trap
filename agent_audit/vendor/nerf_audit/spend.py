"""API-equivalent compute spend estimator and per-(account, plan) Codex credit drawdown ledger."""
from __future__ import annotations

from collections import defaultdict
from typing import Any, Iterable

# Default public list-price schedules (USD per 1M tokens)
# Users may pass custom pricing overrides (e.g., exported from local client cache).
CLAUDE_RATES_PER_M: dict[str, dict[str, float]] = {
    "opus-5":   {"in": 5.00,  "cw": 6.25,  "cr": 0.50, "out": 25.00},
    "fable-5":  {"in": 10.00, "cw": 12.50, "cr": 1.00, "out": 50.00},
    "opus-4-8": {"in": 5.00,  "cw": 6.25,  "cr": 0.50, "out": 25.00},
    "opus-4-7": {"in": 5.00,  "cw": 6.25,  "cr": 0.50, "out": 25.00},
    "opus-4-6": {"in": 5.00,  "cw": 6.25,  "cr": 0.50, "out": 25.00},
    "opus-4-5": {"in": 5.00,  "cw": 6.25,  "cr": 0.50, "out": 25.00},
    "opus-4":   {"in": 15.00, "cw": 18.75, "cr": 1.50, "out": 75.00},
    "sonnet":   {"in": 3.00,  "cw": 3.75,  "cr": 0.30, "out": 15.00},
    "haiku":    {"in": 1.00,  "cw": 1.25,  "cr": 0.10, "out": 5.00},
}

CODEX_RATES_PER_M: dict[str, dict[str, float]] = {
    "gpt-6":    {"in": 2.50, "cr": 0.25, "out": 15.00},
    "gpt-5.6":  {"in": 2.00, "cr": 0.20, "out": 12.00},
    "gpt-5.5":  {"in": 1.75, "cr": 0.175, "out": 14.00},
    "gpt-5.3":  {"in": 1.75, "cr": 0.175, "out": 14.00},
    "gpt-5.2":  {"in": 1.75, "cr": 0.175, "out": 14.00},
    "gpt-5.1":  {"in": 1.25, "cr": 0.125, "out": 10.00},
    "default":  {"in": 2.00, "cr": 0.20, "out": 12.00},
}

GEMINI_RATES_PER_M: dict[str, dict[str, float]] = {
    "neon":     {"in": 2.50, "cr": 0.25, "out": 15.00},
    "carbon":   {"in": 2.00, "cr": 0.20, "out": 12.00},
    "hydrogen": {"in": 1.25, "cr": 0.125, "out": 10.00},
    "flash":    {"in": 0.30, "cr": 0.03, "out": 2.50},
    "default":  {"in": 1.25, "cr": 0.125, "out": 10.00},
}

DEFAULT_CODEX_USD_PER_CREDIT = 0.04  # $40 per 1,000 Codex credits


def get_claude_rate(model: str) -> dict[str, float]:
    m = (model or "").lower()
    if "haiku" in m:
        return CLAUDE_RATES_PER_M["haiku"]
    if "sonnet" in m:
        return CLAUDE_RATES_PER_M["sonnet"]
    for key in ("fable-5", "opus-5", "opus-4-8", "opus-4-7", "opus-4-6", "opus-4-5"):
        if key in m:
            return CLAUDE_RATES_PER_M[key]
    return CLAUDE_RATES_PER_M["opus-5"]


def get_codex_rate(model: str) -> dict[str, float]:
    m = (model or "").lower()
    for key in ("gpt-6", "gpt-5.6", "gpt-5.5", "gpt-5.3", "gpt-5.2", "gpt-5.1"):
        if key in m:
            return CODEX_RATES_PER_M[key]
    return CODEX_RATES_PER_M["default"]


def get_gemini_rate(model: str) -> dict[str, float]:
    m = (model or "").lower()
    if "qwen" in m or "local" in m:
        return {"in": 0.0, "cr": 0.0, "out": 0.0}
    for key in ("neon", "carbon", "hydrogen", "flash"):
        if key in m:
            return GEMINI_RATES_PER_M[key]
    return GEMINI_RATES_PER_M["default"]


_LOCAL_CLIENTS = frozenset(("local", "pi_local", "hermes"))


def infer_client_from_model(model: str) -> str:
    """Infer billing family ('claude', 'codex', 'gemini_agy', or 'local') from a model identifier."""
    m = (model or "").lower()
    if any(k in m for k in ("qwen", "local", "llama", "mistral", "deepseek", "open-model")):
        return "local"
    if any(k in m for k in ("claude", "fable", "opus", "sonnet", "haiku")):
        return "claude"
    if "gpt-" in m or "codex" in m:
        return "codex"
    if any(k in m for k in ("gemini", "neon", "carbon", "hydrogen", "flash")):
        return "gemini_agy"
    return "local"


def estimate_turn_usd(
    client: str,
    model: str,
    tok_in: int = 0,
    tok_cr: int = 0,
    tok_cw: int = 0,
    tok_out: int = 0,
) -> float:
    """Compute API-equivalent USD for a single turn."""
    eff_client = client or infer_client_from_model(model)
    m_low = (model or "").lower()
    if eff_client in _LOCAL_CLIENTS and not any(k in m_low for k in ("claude", "fable", "opus", "sonnet", "haiku", "gpt-")):
        return 0.0
    if eff_client == "claude" or any(k in m_low for k in ("claude", "fable", "opus", "sonnet", "haiku")):
        rt = get_claude_rate(model)
        return (tok_in * rt["in"] + tok_cw * rt["cw"] + tok_cr * rt["cr"] + tok_out * rt["out"]) / 1e6
    if eff_client == "codex" or "gpt-" in m_low:
        rt = get_codex_rate(model)
        uncached_in = max(0, tok_in - tok_cr)
        cw_rate = rt.get("cw", rt["in"])
        return (uncached_in * rt["in"] + tok_cw * cw_rate + tok_cr * rt["cr"] + tok_out * rt["out"]) / 1e6
    rt = get_gemini_rate(model)
    uncached_in = max(0, tok_in - tok_cr)
    cw_rate = rt.get("cw", rt["in"])
    return (uncached_in * rt["in"] + tok_cw * cw_rate + tok_cr * rt["cr"] + tok_out * rt["out"]) / 1e6


def compute_redirect_and_refusal_spend(turns: Iterable[dict[str, Any]]) -> dict[str, Any]:
    """Compute billed-vs-served redirect cost deltas, redirect cache-write spikes, and refusal-turn spend.

    Uses public list-price schedules (Fable $10/$50, Opus $5/$25, Sonnet $3/$15, Haiku $1/$5,
    GPT-6/5, Gemini, Local $0) across symmetric audit turn records.
    """
    from . import detectors as D

    redirected_turns = 0
    requested_tier_usd = 0.0
    served_tier_usd = 0.0
    tier_delta_usd = 0.0
    redirect_cache_write_tokens = 0
    redirect_cache_write_usd = 0.0
    redirect_cache_write_spikes = 0
    refusal_billed_turns = 0
    refusal_billed_tokens = 0
    refusal_billed_usd = 0.0

    for t in turns:
        client = str(t.get("client") or "")
        orig_m = str(t.get("orig_model") or t.get("requested_model") or "")
        sess_start_m = str(t.get("session_start_model") or "")
        srv_m = str(t.get("resp_model") or t.get("served_model") or orig_m)

        has_breakdown = any(k in t for k in ("tok_in", "tok_cw", "tok_cr", "tok_out"))
        if has_breakdown:
            tok_in = int(t.get("tok_in") or 0)
            tok_cw = int(t.get("tok_cw") or 0)
            tok_cr = int(t.get("tok_cr") or 0)
            tok_out = int(t.get("tok_out") or 0)
        else:
            tok_in = int(t.get("tok_total") or 0)
            tok_cw = 0
            tok_cr = 0
            tok_out = 0
        tok_sum = int(t.get("tok_total") or (tok_in + tok_cw + tok_cr + tok_out))

        eff_req = orig_m
        if (
            sess_start_m
            and sess_start_m != "unknown"
            and srv_m
            and srv_m != "unknown"
            and D.model_tier(sess_start_m) > D.model_tier(srv_m)
        ):
            if not eff_req or eff_req == "unknown" or D.model_tier(sess_start_m) > D.model_tier(eff_req):
                eff_req = sess_start_m

        is_redirect = bool(t.get("f_model_downgrade")) or (
            bool(eff_req)
            and bool(srv_m)
            and eff_req != "unknown"
            and srv_m != "unknown"
            and eff_req.strip().lower() != srv_m.strip().lower()
        )
        if is_redirect:
            redirected_turns += 1
            req_u = estimate_turn_usd(client, eff_req, tok_in=tok_in, tok_cr=tok_cr, tok_cw=tok_cw, tok_out=tok_out)
            srv_u = estimate_turn_usd(client, srv_m, tok_in=tok_in, tok_cr=tok_cr, tok_cw=tok_cw, tok_out=tok_out)
            requested_tier_usd += req_u
            served_tier_usd += srv_u
            tier_delta_usd += req_u - srv_u
            if tok_cw > 0:
                redirect_cache_write_tokens += tok_cw
                redirect_cache_write_usd += estimate_turn_usd(client, srv_m, tok_cw=tok_cw)
                redirect_cache_write_spikes += 1

        if bool(t.get("f_native_refusal")):
            recorded_usd = float(t.get("usd") or 0.0)
            if tok_sum > 0 or recorded_usd > 0.0:
                refusal_billed_turns += 1
                refusal_billed_tokens += tok_sum
                ref_u = recorded_usd if recorded_usd > 0.0 else estimate_turn_usd(
                    client, srv_m or eff_req, tok_in=tok_in, tok_cr=tok_cr, tok_cw=tok_cw, tok_out=tok_out
                )
                refusal_billed_usd += ref_u

    return {
        "redirected_turns": redirected_turns,
        "requested_tier_usd": round(requested_tier_usd, 4),
        "served_tier_usd": round(served_tier_usd, 4),
        "tier_delta_usd": round(tier_delta_usd, 4),
        "redirect_cache_write_tokens": redirect_cache_write_tokens,
        "redirect_cache_write_usd": round(redirect_cache_write_usd, 4),
        "redirect_cache_write_spikes": redirect_cache_write_spikes,
        "refusal_billed_turns": refusal_billed_turns,
        "refusal_billed_tokens": refusal_billed_tokens,
        "refusal_billed_usd": round(refusal_billed_usd, 4),
    }


def compute_credit_drawdown_ledger(
    snapshots: Iterable[dict[str, Any]],
    usd_per_credit: float = DEFAULT_CODEX_USD_PER_CREDIT,
    topup_min_jump: float = 50.0,
) -> dict[str, Any]:
    """Compute account- and plan-separated overage credit drawdowns from balance snapshots.

    Uses hourly-minimum smoothing per (account_id, plan_type) to suppress stale concurrent-worker
    jitter and multi-account interleaving so drawdowns and top-ups are never inflated.

    Each snapshot dict should provide:
        - ts: ISO timestamp string (e.g. '2026-10-15T14:22:01Z')
        - balance: float numeric credit balance
        - account_id: str (optional, defaults to 'default')
        - plan_type: str (optional, defaults to 'unknown')
    """
    hourly_min: dict[tuple[str, str], dict[str, float]] = defaultdict(dict)
    n_snap = 0
    peak_bal = 0.0

    for s in snapshots:
        bal = s.get("balance")
        ts = str(s.get("ts") or "")
        if bal is None or len(ts) < 13:
            continue
        try:
            b = float(bal)
        except (TypeError, ValueError):
            continue
        if b < 0:
            continue
        n_snap += 1
        peak_bal = max(peak_bal, b)
        key = (str(s.get("account_id") or "default"), str(s.get("plan_type") or "unknown"))
        hr = ts[:13]  # YYYY-MM-DDTHH
        cur = hourly_min[key].get(hr)
        if cur is None or b < cur:
            hourly_min[key][hr] = b

    tot_drawdown = 0.0
    tot_topups = 0.0
    drawdown_by_month: dict[str, float] = defaultdict(float)
    topups_by_month: dict[str, float] = defaultdict(float)

    for (_acct, _plan), hrs in hourly_min.items():
        sorted_hrs = sorted(hrs.items())
        prev_b: float | None = None
        for hr, b in sorted_hrs:
            mo = hr[:7]
            if prev_b is not None:
                delta = b - prev_b
                if delta < 0:
                    d = -delta
                    tot_drawdown += d
                    drawdown_by_month[mo] += d
                elif delta >= topup_min_jump:
                    tot_topups += delta
                    topups_by_month[mo] += delta
            prev_b = b

    return {
        "snapshots_processed": n_snap,
        "account_plan_series": len(hourly_min),
        "peak_balance_credits": round(peak_bal, 2),
        "drawdown_credits": round(tot_drawdown, 2),
        "topups_credits": round(tot_topups, 2),
        "est_overage_usd": round(tot_drawdown * usd_per_credit, 2),
        "usd_per_credit": usd_per_credit,
        "drawdown_by_month": {k: round(v, 2) for k, v in sorted(drawdown_by_month.items())},
        "est_overage_usd_by_month": {k: round(v * usd_per_credit, 2) for k, v in sorted(drawdown_by_month.items())},
        "topups_by_month": {k: round(v, 2) for k, v in sorted(topups_by_month.items())},
    }
