"""Self-tests for update_warp_endpoints (stdlib unittest, no network).

Run: python3 -m unittest scripts.test_update_warp_endpoints
 or: python3 scripts/test_update_warp_endpoints.py
Also collected by the repo CI pytest run.
"""

import json
import os
import subprocess
import sys
import tempfile
import unittest
from datetime import date, timedelta

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import update_warp_endpoints as u

DAY = date(2026, 12, 29)


def make_table(entries, version=1):
    return {"version": version, "updated_at": "2026-12-29T00:00:00Z",
            "endpoints": entries}


def make_state(entries, first_seen=DAY - timedelta(days=1),
               source="auto", miss_streak=0):
    return {u.entry_key(e): {
        "first_seen": first_seen.isoformat(),
        "last_seen": first_seen.isoformat(),
        "source": source,
        "miss_streak": miss_streak,
    } for e in entries}


class InitialTableTest(unittest.TestCase):
    def test_initial_table_valid_and_sized(self):
        entries = u.initial_endpoints()
        self.assertEqual(u.validate_table(make_table(entries)), [])
        self.assertTrue(128 <= len(entries) <= 256)
        self.assertEqual(len(entries), sum(u.SEGMENT_QUOTAS.values()))

    def test_initial_table_deterministic(self):
        self.assertEqual(u.initial_endpoints(), u.initial_endpoints())

    def test_initial_table_good_segments_first(self):
        entries = u.initial_endpoints()
        head_segments = {".".join(e["ip"].split(".")[:3])
                         for e in entries[:48]}
        self.assertEqual(head_segments, {"162.159.193", "162.159.204"})
        self.assertTrue(all(e["port"] in u.PRIMARY_PORTS for e in entries))
        protocols = {e["protocol"] for e in entries}
        self.assertEqual(protocols, {"awg", "wg"})

    def test_published_entries_have_no_state_fields(self):
        for entry in u.initial_endpoints():
            self.assertEqual(set(entry), {"ip", "port", "protocol"})


class ValidationTest(unittest.TestCase):
    def assert_rejected(self, entry):
        errors = u.validate_table(make_table([entry]))
        self.assertTrue(errors, f"expected rejection: {entry}")

    def test_rejects_out_of_segment(self):
        self.assert_rejected(
            {"ip": "1.2.3.4", "port": 2408, "protocol": "awg"})
        # PC-only supplement segments must not enter the shared table.
        self.assert_rejected(
            {"ip": "198.41.192.10", "port": 2408, "protocol": "awg"})
        self.assert_rejected(
            {"ip": "190.93.240.10", "port": 2408, "protocol": "wg"})

    def test_rejects_masque_segment(self):
        self.assert_rejected(
            {"ip": "162.159.198.1", "port": 2408, "protocol": "awg"})
        self.assert_rejected(
            {"ip": "162.159.193.10", "port": 2408, "protocol": "masque"})

    def test_rejects_illegal_ports(self):
        for port in (443, 53, 0, 65535, "2408"):
            self.assert_rejected(
                {"ip": "162.159.193.10", "port": port, "protocol": "awg"})

    def test_rejects_bad_host_octets(self):
        for ip in ("162.159.193.0", "162.159.193.255",
                   "162.159.193.01", "162.159.193.999"):
            self.assert_rejected(
                {"ip": ip, "port": 2408, "protocol": "awg"})

    def test_rejects_over_512_and_duplicates(self):
        entries = [{"ip": f"162.159.193.{i % 253 + 2}", "port": 2408,
                    "protocol": "awg" if i < 253 else "wg"}
                   for i in range(513)]
        # 513 entries but host octet repeats across protocols only;
        # make them unique by port where needed.
        entries = [dict(e, port=u.PRIMARY_PORTS[i % 4])
                   for i, e in enumerate(entries)]
        errors = u.validate_table(make_table(entries))
        self.assertTrue(any("512" in e for e in errors), errors)
        dup = {"ip": "162.159.193.10", "port": 2408, "protocol": "awg"}
        errors = u.validate_table(make_table([dup, dict(dup)]))
        self.assertTrue(any("duplicate" in e for e in errors), errors)

    def test_rejects_bad_version_and_timestamp(self):
        good = [{"ip": "162.159.193.10", "port": 2408, "protocol": "awg"}]
        self.assertTrue(u.validate_table(make_table(good, version=0)))
        bad = make_table(good)
        bad["updated_at"] = "yesterday"
        self.assertTrue(u.validate_table(bad))


class RotationTest(unittest.TestCase):
    def test_candidate_pool_deterministic_by_date(self):
        self.assertEqual(u.candidate_pool(DAY, 40),
                         u.candidate_pool(DAY, 40))
        self.assertNotEqual(u.candidate_pool(DAY, 40),
                            u.candidate_pool(DAY + timedelta(days=1), 40))
        for entry in u.candidate_pool(DAY, 40):
            self.assertIsNone(u.validate_entry(entry))

    def test_additions_capped_and_change_ratio_capped(self):
        entries = u.initial_endpoints()[:100]
        table, state = make_table(entries), make_state(entries)
        new_table, _, summary = u.rotate(table, state, DAY)
        self.assertLessEqual(len(summary["added"]), u.MAX_ADD_PER_RUN)
        self.assertLessEqual(len(summary["added"]) + len(summary["removed"]),
                             int(100 * u.MAX_CHANGE_RATIO))
        self.assertEqual(u.validate_table(new_table), [])

    def test_age_eviction_oldest_first(self):
        entries = u.initial_endpoints()
        state = make_state(entries,
                           first_seen=DAY - timedelta(days=u.MAX_AGE_DAYS + 30))
        # One young entry must survive while old ones rotate out.
        young = entries[0]
        state[u.entry_key(young)]["first_seen"] = DAY.isoformat()
        _, _, summary = u.rotate(make_table(entries), state, DAY)
        self.assertTrue(summary["removed"])
        self.assertNotIn(u.entry_key(young), summary["removed"])
        self.assertLessEqual(len(summary["removed"]) + len(summary["added"]),
                             int(len(entries) * u.MAX_CHANGE_RATIO))

    def test_manual_entries_never_removed(self):
        entries = u.initial_endpoints()
        old = DAY - timedelta(days=365)
        state = make_state(entries, first_seen=old, source="manual",
                           miss_streak=99)
        new_table, _, summary = u.rotate(
            make_table(entries), state, DAY,
            probe_results={u.entry_key(e): False for e in entries},
            enable_probe_removal=True)
        self.assertEqual(summary["removed"], [])
        self.assertEqual(len(new_table["endpoints"]),
                         len(entries) + len(summary["added"]))

    def test_hand_added_entry_adopted_as_manual(self):
        entries = u.initial_endpoints()
        hand = {"ip": "162.159.193.250", "port": 2408, "protocol": "awg"}
        if u.entry_key(hand) in {u.entry_key(e) for e in entries}:
            hand["ip"] = "162.159.193.251"
        entries = entries + [hand]
        state = make_state(entries[:-1],
                           first_seen=DAY - timedelta(days=365))
        new_table, new_state, summary = u.rotate(
            make_table(entries), state, DAY)
        self.assertNotIn(u.entry_key(hand), summary["removed"])
        self.assertEqual(new_state[u.entry_key(hand)]["source"], "manual")
        # Manual entries sort to the front (human intent first).
        self.assertEqual(new_table["endpoints"][0], hand)

    def test_probe_removal_off_by_default(self):
        entries = u.initial_endpoints()
        state = make_state(entries, miss_streak=10)
        _, _, summary = u.rotate(make_table(entries), state, DAY)
        self.assertEqual(summary["removed"], [])

    def test_probe_removal_after_three_consecutive_misses(self):
        entries = u.initial_endpoints()
        state = make_state(entries)
        table = make_table(entries)
        target = u.entry_key(entries[5])
        for streak in (1, 2):
            table, state, summary = u.rotate(
                table, state, DAY + timedelta(days=streak),
                probe_results={target: False}, enable_probe_removal=True)
            self.assertNotIn(target, summary["removed"])
            self.assertEqual(state[target]["miss_streak"], streak)
        table, state, summary = u.rotate(
            table, state, DAY + timedelta(days=3),
            probe_results={target: False}, enable_probe_removal=True)
        self.assertIn(target, summary["removed"])
        # A success resets the streak.
        other = u.entry_key(entries[6])
        state[other]["miss_streak"] = 2
        _, state, summary = u.rotate(
            table, state, DAY + timedelta(days=4),
            probe_results={other: True}, enable_probe_removal=True)
        self.assertEqual(state[other]["miss_streak"], 0)
        self.assertNotIn(other, summary["removed"])

    def test_never_exceeds_512(self):
        entries = []
        for segment in u.SEGMENTS:
            for host in range(2, 34):
                entries.append({"ip": f"{segment}.{host}", "port": 2408,
                                "protocol": "awg"})
        entries = entries[:512]
        new_table, _, summary = u.rotate(
            make_table(entries), make_state(entries), DAY)
        self.assertLessEqual(len(new_table["endpoints"]), 512)
        self.assertEqual(summary["added"], [])


class CliTest(unittest.TestCase):
    def run_cli(self, cwd, *extra):
        script = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                              "update_warp_endpoints.py")
        return subprocess.run(
            [sys.executable, script, "--date", DAY.isoformat(),
             "--now", "2026-12-29T03:17:00Z", *extra],
            cwd=cwd, capture_output=True, text=True)

    def test_init_then_idempotent_then_version_increments(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = self.run_cli(tmp, "--init")
            self.assertEqual(result.returncode, 0, result.stderr)
            with open(os.path.join(tmp, "warp-endpoints.json")) as fh:
                table = json.load(fh)
            self.assertEqual(table["version"], 1)
            self.assertEqual(u.validate_table(table), [])
            with open(os.path.join(tmp, "warp-endpoints-state.json")) as fh:
                state = json.load(fh)
            self.assertEqual(len(state), len(table["endpoints"]))

            # A same-day maintenance run may top the table up once, but
            # the next same-day rerun must be a byte-identical no-op
            # (today's additions count against today's budget).
            result = self.run_cli(tmp)
            self.assertEqual(result.returncode, 0, result.stderr)
            with open(os.path.join(tmp, "warp-endpoints.json"), "rb") as fh:
                before = fh.read()
            with open(os.path.join(tmp, "warp-endpoints-state.json")) as fh:
                state = json.load(fh)
            result = self.run_cli(tmp)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertFalse(json.loads(result.stdout)["changed"])
            with open(os.path.join(tmp, "warp-endpoints.json"), "rb") as fh:
                self.assertEqual(fh.read(), before)

            # Age everything past the limit: rotation must change the
            # table and bump version exactly once.
            for record in state.values():
                record["first_seen"] = (
                    DAY - timedelta(days=u.MAX_AGE_DAYS + 1)).isoformat()
            with open(os.path.join(tmp, "warp-endpoints-state.json"),
                      "w") as fh:
                json.dump(state, fh)
            result = self.run_cli(tmp)
            self.assertEqual(result.returncode, 0, result.stderr)
            out = json.loads(result.stdout)
            self.assertTrue(out["changed"])
            version_before = json.loads(before)["version"]
            self.assertEqual(out["version"], version_before + 1)
            with open(os.path.join(tmp, "warp-endpoints.json")) as fh:
                table2 = json.load(fh)
            self.assertEqual(table2["version"], version_before + 1)
            self.assertEqual(u.validate_table(table2), [])
            self.assertLessEqual(
                len(out["added"]) + len(out["removed"]),
                int(out["size_before"] * u.MAX_CHANGE_RATIO))

    def test_invalid_existing_table_not_touched(self):
        with tempfile.TemporaryDirectory() as tmp:
            bad = make_table([{"ip": "162.159.198.1", "port": 2408,
                               "protocol": "awg"}])
            path = os.path.join(tmp, "warp-endpoints.json")
            with open(path, "w") as fh:
                json.dump(bad, fh)
            result = self.run_cli(tmp)
            self.assertNotEqual(result.returncode, 0)
            with open(path) as fh:
                self.assertEqual(json.load(fh), bad)


class EmitPublicTest(unittest.TestCase):
    """Stateless deterministic generation for the scheduled pipeline."""

    def base(self, version=1):
        return make_table(u.initial_endpoints(), version=version)

    def keys(self, table):
        return {u.entry_key(e) for e in table["endpoints"]}

    def test_deterministic_same_epoch(self):
        table_a, summary_a = u.build_public_table(self.base(), DAY)
        table_b, _ = u.build_public_table(self.base(), DAY)
        self.assertEqual(table_a, table_b)
        # The other day of the same 2-day epoch yields the same table,
        # so a 6-hourly pipeline regenerates byte-identical content.
        start = u.epoch_start(u.epoch_index(DAY))
        table_c, _ = u.build_public_table(
            self.base(), start + timedelta(days=1))
        self.assertEqual(table_a, table_c)
        self.assertEqual(u.validate_table(table_a), [])
        self.assertEqual(summary_a["epoch"], u.epoch_index(DAY))

    def test_base_retained_verbatim_and_first(self):
        base = self.base()
        table, summary = u.build_public_table(base, DAY)
        self.assertEqual(table["endpoints"][:len(base["endpoints"])],
                         base["endpoints"])
        self.assertEqual(summary["base_size"], len(base["endpoints"]))
        self.assertLessEqual(len(table["endpoints"]), 256)
        self.assertLessEqual(summary["rotation_size"],
                             u.EPOCH_ADD * u.WINDOW_EPOCHS)
        for size in summary["cohort_sizes"]:
            self.assertLessEqual(size, u.MAX_ADD_PER_RUN)

    def test_version_and_updated_at_follow_epoch(self):
        base = self.base(version=7)
        table, summary = u.build_public_table(base, DAY)
        index = u.epoch_index(DAY)
        self.assertEqual(table["version"], 7 + index)
        self.assertEqual(
            table["updated_at"],
            u.epoch_start(index).isoformat() + "T00:00:00Z")
        later, _ = u.build_public_table(
            base, DAY + timedelta(days=u.EPOCH_DAYS))
        self.assertEqual(later["version"], table["version"] + 1)
        self.assertGreater(later["updated_at"], table["updated_at"])

    def test_epoch_advance_adds_and_window_evicts(self):
        base = self.base()
        base_keys = self.keys(base)
        table_now, _ = u.build_public_table(base, DAY)
        next_day = DAY + timedelta(days=u.EPOCH_DAYS)
        table_next, _ = u.build_public_table(base, next_day)
        added = self.keys(table_next) - self.keys(table_now)
        removed = self.keys(table_now) - self.keys(table_next)
        # One cohort in, the oldest cohort out; base never churns and
        # the change ratio stays bounded.
        self.assertTrue(added)
        self.assertLessEqual(len(added), u.EPOCH_ADD)
        self.assertLessEqual(len(removed), u.EPOCH_ADD)
        self.assertFalse(removed & base_keys)
        self.assertLessEqual(
            (len(added) + len(removed)) / len(table_now["endpoints"]),
            u.MAX_CHANGE_RATIO)
        # After a full window of epochs, none of today's rotation
        # cohorts remain (entries may only persist via the base).
        far_day = DAY + timedelta(
            days=u.EPOCH_DAYS * u.WINDOW_EPOCHS)
        table_far, _ = u.build_public_table(base, far_day)
        rotation_now = self.keys(table_now) - base_keys
        rotation_far = self.keys(table_far) - base_keys
        self.assertFalse(rotation_now & rotation_far)

    def test_oversized_base_capped_at_target(self):
        entries = []
        for segment in u.SEGMENTS:
            for host in range(2, 20):
                entries.append({"ip": f"{segment}.{host}",
                                "port": 2408, "protocol": "awg"})
        base = make_table(entries[:280])
        table, summary = u.build_public_table(base, DAY)
        self.assertEqual(len(table["endpoints"]), 280)
        self.assertEqual(summary["rotation_size"], 0)
        self.assertEqual(u.validate_table(table), [])

    def test_invalid_base_raises_and_writes_nothing(self):
        with tempfile.TemporaryDirectory() as tmp:
            base_path = os.path.join(tmp, "warp-endpoints.json")
            out_path = os.path.join(tmp, "public",
                                    "warp-endpoints.json")
            bad = make_table([{"ip": "162.159.198.1", "port": 2408,
                               "protocol": "awg"}])
            with open(base_path, "w") as fh:
                json.dump(bad, fh)
            with self.assertRaises(ValueError):
                u.emit_public_table(base_path, out_path, DAY)
            self.assertFalse(os.path.exists(out_path))
            # A pre-existing good output is left untouched on failure.
            os.makedirs(os.path.dirname(out_path))
            with open(out_path, "w") as fh:
                fh.write("previous good table")
            with self.assertRaises(ValueError):
                u.emit_public_table(base_path, out_path, DAY)
            with open(out_path) as fh:
                self.assertEqual(fh.read(), "previous good table")

    def test_emit_public_file_and_cli(self):
        with tempfile.TemporaryDirectory() as tmp:
            base_path = os.path.join(tmp, "warp-endpoints.json")
            with open(base_path, "w") as fh:
                json.dump(self.base(), fh)
            out_path = os.path.join(tmp, "public",
                                    "warp-endpoints.json")
            summary = u.emit_public_table(base_path, out_path, DAY)
            with open(out_path, "rb") as fh:
                first = fh.read()
            table = json.loads(first)
            self.assertEqual(u.validate_table(table), [])
            self.assertEqual(len(table["endpoints"]), summary["size"])
            # Rerun in the same epoch: byte-identical.
            u.emit_public_table(base_path, out_path, DAY)
            with open(out_path, "rb") as fh:
                self.assertEqual(fh.read(), first)
            # CLI form used by hand / debugging.
            cli_out = os.path.join(tmp, "cli.json")
            script = os.path.join(
                os.path.dirname(os.path.abspath(__file__)),
                "update_warp_endpoints.py")
            result = subprocess.run(
                [sys.executable, script, "--table", base_path,
                 "--date", DAY.isoformat(),
                 "--emit-public", cli_out],
                capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            with open(cli_out, "rb") as fh:
                self.assertEqual(fh.read(), first)


if __name__ == "__main__":
    unittest.main()
