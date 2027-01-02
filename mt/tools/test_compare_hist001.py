"""Portable synthetic regression tests. No game, fixture downloads or writes."""
from base64 import b64decode
from contextlib import redirect_stdout, redirect_stderr
from io import BytesIO, StringIO
import json
from pathlib import Path
import unittest
from unittest.mock import patch

if __package__:
    from . import compare_hist001 as tool
else:
    import compare_hist001 as tool


def block(name, content, depth):
    tabs = "\t" * depth
    return f"{tabs}{name}=\n{tabs}{{\n{content}{tabs}}}\n"


def sample(swap=False):
    ids = dict(zip(tool.PLANETS, range(601, 608)))
    if swap:
        ids[199], ids[289] = ids[289], ids[199]
    groups = jobs = colonies = ""
    for p, h in ids.items():
        group = block("key", '\t\t\tspecies=2656\n\t\t\tcategory="civilian"\n', 2)
        group += f"\t\tplanet={p}\n\t\tsize=1\n\t\tpower=0.01\n\t\thappiness=0.5\n"
        group += block("factions", block("objects", "\t\t\t\t20\n", 3), 2)
        groups += block(h, group, 1)
        job = f'\t\ttype="civilian"\n\t\tplanet={p}\n'
        job += block("pop_groups", f"\t\t\t{{\n\t\t\t\tpop_group={h}\n\t\t\t\tamount=1\n\t\t\t}}\n", 2)
        jobs += block(p + 1000, job, 1)
        colony = block("pop_groups", f"\t\t\t123{p} {h} \n", 2)
        colony += block("pop_jobs", f"\t\t\t{p+1000} \n", 2)
        colonies += block(p, colony + "\t\tstability=82.0\n", 1)
    owner = block("owned_planets", "\t\t\t" + " ".join(map(str, ids)) + "\n", 2)
    owner += block("ai", "".join(f"\t\t\t{k}=99\n" for k in tool.RANDOM), 2)
    faction = "\t\tcountry=16777233\n" + block("members", "\t\t\t601 602 603 604 605 606 607\n", 2)
    return ('version="Corona Borealis v4.6.2"\ndate="2330.04.08"\ntick=0\n'
            + block("pop_groups", groups + "\t55=none\n", 0)
            + block("pop_jobs", jobs, 0) + block("colony", colonies, 0)
            + block("country", block(16777233, owner, 1), 0)
            + block("pop_factions", block(20, faction, 1), 0)).encode()


def read(data):
    return tool.read(BytesIO(data))


def cli(files, *args):
    output = StringIO()
    with patch.object(Path, "open", lambda self, mode: BytesIO(files[self.name])), \
            redirect_stdout(output), redirect_stderr(StringIO()):
        status = tool.main(["a", "b", *args])
    return status, [json.loads(line) for line in output.getvalue().splitlines()]


class CompareTests(unittest.TestCase):
    def test_identity_and_control(self):
        self.assertEqual(cli(dict(a=sample(), b=sample()))[0], 0)
        rc, rows = cli(dict(a=sample(), b=sample(), c=sample(True)), "--control", "c")
        self.assertEqual(rc, 1)
        self.assertEqual([item["pair"] for item in rows if "pair" in item], [["a", "b"], ["b", "c"]])

    def test_swap_retains_faction_positions_and_original_differences(self):
        rc, rows = cli(dict(a=sample(), b=sample(True)), "--raw")
        self.assertEqual(rc, 1)
        self.assertEqual(rows[-2]["raw_line_differences"], len(rows) - 3)
        diff = rows[-1]["differences"]
        self.assertTrue(diff["faction_members_equal"])
        self.assertEqual(set(diff["planets"]), {"199", "289"})
        self.assertEqual(diff["planets"]["199"]["changed_records"], [])
        self.assertEqual(diff["planets"]["199"]["fields"]["faction_index"], [1, 3])

    def test_real_values_and_unlisted_fields(self):
        for before, after, record in [
            (b"power=0.01", b"power=0.025", "group"), (b"size=1", b"size=2", "group"),
            (b"happiness=0.5", b"happiness=0.6", "group"),
            (b"amount=1", b"amount=2", "job"), (b"stability=82.0", b"stability=82.0006", "colony"),
            (b"123199 601", b"601 123199", "colony"),
        ]:
            with self.subTest(field=before):
                change = tool.compare(read(sample()), read(sample().replace(before, after, 1)))
                self.assertEqual(change["planets"][199]["changed_records"], [record])

    def test_civilian_job_requires_one_direct_type(self):
        direct = b'\t\ttype="civilian"\n'
        nested = b'\t\tmodifier=\n\t\t{\n\t\t\ttype="civilian"\n\t\t}\n'
        other = b'\t\ttype="miner"\n'
        for ending in (b"\n", b"\r\n"):
            for replacement in (other + nested, direct + other, direct + direct):
                with self.subTest(ending=ending, replacement=replacement):
                    bad = sample().replace(direct, replacement, 1).replace(b"\n", ending)
                    self.assertEqual(cli(dict(a=bad, b=bad))[0], 2)

        # An unrelated job on this planet must not make the real job ambiguous.
        extra = block(9999, (other + nested).decode() + "\t\tplanet=199\n", 1).encode()
        data = sample().replace(b"\t1199=\n", extra + b"\t1199=\n", 1)
        self.assertEqual(read(data).planets[199]["job"], 1199)

    def test_ai_counters_are_separate(self):
        for field in tool.RANDOM:
            target = b"\t\t\t" + field.encode() + b"=99"
            changed = sample().replace(target, target[:-2] + b"100")
            self.assertEqual(tool.compare(read(sample()), read(changed))["ai"], {field: [99, 100]})

    def test_invalid_identity_and_references(self):
        for before, after in [
            (b"\t601=\n", b"\t602=\n"), (b"planet=199\n", b"planet=289\n"),
            (b"species=2656", b"species=2657"), (b"pop_jobs=\n{", b"lost_jobs=\n{"),
            (b"power=0.01\n", b"power=0.01\n\t\tpower=0.02\n"),
            (b"pop_group=601", b"pop_group=603"), (b"123199 601", b"123199 602"),
            (b"123199 601", b"123199 601 601"), (b"\t1199 \n", b"\t1289 \n"),
            (b"601 602 603", b"602 603"), (b"601 602 603", b"601 601 602 603"),
            (b"199 279 289", b"279 289"), (b"country=16777233", b"country=17"),
            (b"\t\tai=\n", b"\t\tbad_ai=\n"), (b"\t\ttype=", b"\t\tfake_type="),
            (b"\t1199=\n", b"\t1198=\n"), (b"\t\t\trandom_count=99", b"\t\t\trandom_count=bad"),
        ]:
            with self.subTest(change=(before, after)):
                self.assertIn(before, sample())
                with self.assertRaises(ValueError):
                    read(sample().replace(before, after, 1))
        with self.assertRaises(ValueError):
            read(sample()[:-4])

    def test_raw_survives_invalid_or_misaligned_evidence(self):
        for bad in (sample()[:-6], sample().replace(b"tick=0", b"tick=1"),
                    sample().replace(b"2330.04.08", b"2330.04.07"), sample() + b"tick=0\n"):
            rc, rows = cli(dict(a=sample(), b=bad))
            self.assertEqual(rc, 2)
            self.assertGreater(rows[-1]["raw_line_differences"], 0)

    def test_outside_scope_and_trailing_bytes_remain_differences(self):
        rc, rows = cli(dict(a=sample(), b=sample() + b"other=\xff\r\nx"), "--raw")
        self.assertEqual(rc, 1)
        self.assertEqual([b64decode(item["base64"][1]) for item in rows if "base64" in item],
                         [b"other=\xff\r\n", b"x"])
        self.assertIsNone(rows[1]["base64"][0])
        self.assertEqual(rows[-1]["differences"]["planets"], {})


if __name__ == "__main__":
    unittest.main()
