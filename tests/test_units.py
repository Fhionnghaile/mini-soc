"""Unit tests aimed at what mutation testing showed the end-to-end test missed (28 Nov 2026):
exact metric arithmetic, rule boundaries (window edges, thresholds, jitter), and the scenario
generator's ground truth. Each test pins one behaviour a plausible bug would change."""
import sys, pathlib
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "src"))
import pytest
from minisoc import detect, metrics, scenarios


# ---- metrics: exact arithmetic --------------------------------------------------------------
def test_evaluate_counts_tp_fp_fn_exactly():
    labelled = [
        ("brute-force", {"brute-force"}),                 # tp
        ("brute-force", {"brute-force", "data-staging"}), # tp + 1 fp (extra rule on an attack run)
        ("c2-beaconing", set()),                          # fn
        ("", {"data-staging"}),                           # benign run firing: fp
        ("", set()),                                      # benign, quiet
    ]
    m = metrics.evaluate(labelled)
    assert (m["tp"], m["fp"], m["fn"]) == (2, 2, 1)
    assert m["precision"] == pytest.approx(2 / 4)
    assert m["recall"] == pytest.approx(2 / 3)

def test_evaluate_empty_and_all_wrong():
    assert metrics.evaluate([]) == {"tp": 0, "fp": 0, "fn": 0, "precision": 1.0, "recall": 1.0}
    m = metrics.evaluate([("brute-force", {"data-staging"})])
    assert (m["tp"], m["fp"], m["fn"], m["precision"], m["recall"]) == (0, 1, 1, 0.0, 0.0)

def test_mttd_mttr_are_differences_not_sums():
    assert metrics.mttd(100, 100) == 0
    assert metrics.mttd(100, 160) == 60
    assert metrics.mttr(160, 100) == -60   # order matters


# ---- brute force: window and threshold edges ------------------------------------------------
def fails(actor, times):
    return [{"type": "login", "result": "fail", "actor": actor, "ts": t} for t in times]

def test_brute_force_window_edge_is_exclusive():
    # 5 failures, first exactly `within` (60 s) before the last: outside the window, must not fire
    assert detect.brute_force(fails("x", [0, 15, 30, 45, 60])) is None
    # one second tighter: inside, fires on the 5th
    assert detect.brute_force(fails("x", [1, 15, 30, 45, 60])) == 60

def test_brute_force_counts_per_actor_and_only_failures():
    mixed = fails("a", [0, 1, 2]) + fails("b", [3, 4])
    assert detect.brute_force(sorted(mixed, key=lambda e: e["ts"])) is None
    ok = [{"type": "login", "result": "success", "actor": "x", "ts": t} for t in range(5)]
    assert detect.brute_force(ok) is None
    assert detect.brute_force(fails("x", [0, 1, 2]), count=3) == 2


# ---- privilege escalation ------------------------------------------------------------------
def grant(**kw):
    e = {"type": "iam", "action": "grant", "role": "admin", "grantee": "x", "actor": "x", "ts": 7}
    e.update(kw); return e

def test_priv_esc_requires_every_condition():
    assert detect.self_priv_esc([grant()]) == 7
    assert detect.self_priv_esc([grant(role="owner")]) == 7
    for bad in (grant(role="viewer"), grant(action="revoke"), grant(type="login"), grant(grantee="y")):
        assert detect.self_priv_esc([bad]) is None, bad


# ---- beaconing: regularity, minimum hits, jitter -------------------------------------------
def flows(times, actor="h", dst="d"):
    return [{"type": "netflow", "actor": actor, "dst": dst, "ts": t} for t in times]

def test_beaconing_fires_on_the_sixth_regular_hit():
    assert detect.beaconing(flows([0, 60, 120, 180, 240, 300, 360])) == 300

def test_beaconing_needs_min_hits_and_regularity():
    assert detect.beaconing(flows([0, 60, 120, 180, 240])) is None              # only 5
    assert detect.beaconing(flows([0, 60, 120, 400, 460, 520])) is None         # one gap far off
    assert detect.beaconing(flows([0, 62, 120, 182, 240, 302])) == 302          # gaps 62/58: within 5 s of the median
    assert detect.beaconing(flows([0, 63, 120, 183, 240, 303])) is None         # gaps 63/57: 6 s off, not a beacon
    assert detect.beaconing(flows([5, 5, 5, 5, 5, 5])) is None                  # zero gaps never count

def test_beaconing_groups_by_actor_and_destination():
    mixed = flows([0, 120, 240], dst="a") + flows([60, 180, 300], dst="b")
    assert detect.beaconing(mixed) is None


# ---- data staging: threshold and window ------------------------------------------------------
def big(times, size, actor="d"):
    return [{"type": "netflow", "actor": actor, "dst": "x", "bytes": size, "ts": t} for t in times]

def test_data_staging_threshold_is_inclusive():
    assert detect.data_staging(big([0, 1], 50_000_000)) == 1             # exactly 100 MB
    assert detect.data_staging(big([0, 1], 49_999_999)) is None

def test_data_staging_window_expires_old_bytes():
    assert detect.data_staging(big([0, 60], 60_000_000)) is None         # 60 s apart: first expired
    assert detect.data_staging(big([0, 59], 60_000_000)) == 59
    no_dst = [{"type": "netflow", "actor": "d", "dst": "", "bytes": 200_000_000, "ts": 0}]
    assert detect.data_staging(no_dst) is None


# ---- run_all + scenario ground truth -------------------------------------------------------
def test_run_all_returns_only_rules_that_fired_with_their_times():
    ev = fails("x", [0, 1, 2, 3, 4]) + [grant(ts=9)]
    assert detect.run_all(ev) == {"brute-force": 4, "self-privilege-escalation": 9}
    assert detect.run_all([]) == {}

@pytest.mark.parametrize("sc,label,first_detect", [
    ("brute_force", "brute-force", 1_000_120),
    ("priv_esc", "self-privilege-escalation", 1_000_100),
    ("beaconing", "c2-beaconing", 1_000_400),
    ("data_staging", "data-staging", 1_000_103),
])
def test_scenarios_ground_truth_and_measured_detect_time(sc, label, first_detect):
    run = scenarios.generate(sc)
    assert (run.scenario, run.label, run.attack_ts) == (sc, label, 1_000_100)
    assert detect.run_all(run.events) == {label: first_detect}   # only its own rule, at the README time
    assert [e["ts"] for e in run.events] == sorted(e["ts"] for e in run.events)

def test_benign_scenario_shape_and_determinism():
    a, b = scenarios.generate("benign", seed=3), scenarios.generate("benign", seed=3)
    assert a.events == b.events and a.attack_ts is None and a.label == ""
    assert len(a.events) == 40 and a.events[0]["ts"] == 1_000_000 and a.events[-1]["ts"] == 1_000_000 + 39 * 7
    assert all(e["type"] == "login" and e["result"] == "success" and e["actor"] in ("alice", "bob")
               and 100 <= e["bytes"] <= 2000 for e in a.events)
    assert scenarios.generate("benign", seed=4).events != a.events
    with pytest.raises(ValueError):
        scenarios.generate("nonsense")


# ---- second pass (28 Nov), aimed at the 39 survivors of the first re-measure -----------------
def test_evaluate_benign_only_and_attack_only_edges():
    assert metrics.evaluate([("", set())]) == {"tp": 0, "fp": 0, "fn": 0, "precision": 1.0, "recall": 1.0}
    m = metrics.evaluate([("brute-force", set())])
    assert (m["tp"], m["fp"], m["fn"], m["precision"], m["recall"]) == (0, 0, 1, 1.0, 0.0)

def test_beaconing_sorts_unordered_input_and_honours_parameters():
    times = [300, 0, 240, 60, 180, 120]
    assert detect.beaconing(flows(times)) == 300
    assert detect.beaconing(flows([0, 60, 120]), min_hits=3) == 120
    assert detect.beaconing(flows([0, 60, 120, 180, 240, 300]), min_hits=7) is None
    assert detect.beaconing(flows([0, 63, 120, 183, 240, 303]), jitter=6) == 303
    other = [{"type": "dns", "actor": "h", "dst": "d", "ts": t} for t in range(0, 600, 60)]
    assert detect.beaconing(other) is None

def test_data_staging_ignores_zero_byte_flows_and_honours_parameters():
    zero = big([0, 1, 2], 0)
    assert detect.data_staging(zero, threshold=1) is None
    assert detect.data_staging(big([0, 1], 5), threshold=10) == 1
    assert detect.data_staging(big([0, 10], 60_000_000), within=10) is None
    assert detect.data_staging(big([0, 9], 60_000_000), within=10) == 9
    other_actor = big([0], 60_000_000, actor="a") + big([1], 60_000_000, actor="b")
    assert detect.data_staging(other_actor) is None
    login = [{"type": "login", "actor": "d", "dst": "x", "bytes": 200_000_000, "ts": 0}]
    assert detect.data_staging(login) is None

def test_brute_force_honours_within_parameter():
    assert detect.brute_force(fails("x", [0, 5, 10, 15, 20]), within=20) is None
    assert detect.brute_force(fails("x", [0, 5, 10, 15, 20]), within=21) == 20

ATTACK_EVENTS = {   # the exact attacker events each scenario must inject (ground truth)
    "brute_force": [{"ts": 1_000_100 + i * 5, "type": "login", "actor": "mallory", "result": "fail", "dst": "", "bytes": 0} for i in range(6)],
    "priv_esc": [{"ts": 1_000_100, "type": "iam", "actor": "eve", "action": "grant", "role": "admin", "grantee": "eve", "result": "success", "dst": "", "bytes": 0}],
    "beaconing": [{"ts": 1_000_100 + i * 60, "type": "netflow", "actor": "host7", "dst": "198.51.100.9", "result": "", "bytes": 512} for i in range(8)],
    "data_staging": [{"ts": 1_000_100 + i * 3, "type": "netflow", "actor": "dave", "dst": "203.0.113.5", "result": "", "bytes": 60_000_000} for i in range(5)],
}

@pytest.mark.parametrize("sc", list(ATTACK_EVENTS))
def test_scenarios_inject_exactly_the_documented_attack(sc):
    run = scenarios.generate(sc)
    benign = scenarios.generate("benign").events
    attack = [e for e in run.events if e not in benign]
    assert attack == ATTACK_EVENTS[sc]
    assert len(run.events) == len(benign) + len(ATTACK_EVENTS[sc])

def test_scenarios_seed_changes_only_benign_noise():
    a, b = scenarios.generate("brute_force", seed=1), scenarios.generate("brute_force", seed=2)
    assert a.events != b.events
    assert [e for e in a.events if e["actor"] == "mallory"] == [e for e in b.events if e["actor"] == "mallory"]
    assert scenarios.generate("beaconing", start=5).attack_ts == 105
    assert scenarios.ATTACKS == ["brute_force", "priv_esc", "beaconing", "data_staging"]
