import random
import unittest

from detlab.sigma.condition import (
    And,
    ConditionError,
    Ident,
    Not,
    Or,
    Quant,
    compile_condition,
    parse_condition,
)


def searches_for(truth: dict):
    return {name: (lambda e, v=value: v) for name, value in truth.items()}


def ev(cond: str, truth: dict) -> bool:
    return compile_condition(parse_condition(cond), searches_for(truth))({})


class ParserTests(unittest.TestCase):
    def test_precedence_not_and_or(self):
        self.assertEqual(
            parse_condition("a or b and not c"),
            Or((Ident("a"), And((Ident("b"), Not(Ident("c")))))),
        )

    def test_parentheses_override(self):
        self.assertEqual(
            parse_condition("(a or b) and c"),
            And((Or((Ident("a"), Ident("b"))), Ident("c"))),
        )

    def test_keywords_are_case_insensitive(self):
        self.assertEqual(parse_condition("a AND NOT b"), And((Ident("a"), Not(Ident("b")))))

    def test_quantifiers(self):
        self.assertEqual(parse_condition("1 of selection_*"), Quant(1, "selection_*"))
        self.assertEqual(parse_condition("all of them"), Quant(None, "them"))
        self.assertEqual(parse_condition("any of sel*"), Quant(1, "sel*"))
        self.assertEqual(parse_condition("2 of x*"), Quant(2, "x*"))

    def test_identifier_named_like_a_number_prefix(self):
        self.assertEqual(parse_condition("sel_1 and filter"), And((Ident("sel_1"), Ident("filter"))))

    def test_errors(self):
        for bad in ("", "a and", "(a or b", "a b", "and a", "a | count() > 5", "1 of", "0 of them", "a ) b"):
            with self.subTest(bad=bad), self.assertRaises(ConditionError):
                parse_condition(bad)


class EvaluationTests(unittest.TestCase):
    def test_basic(self):
        self.assertTrue(ev("sel and not filter", {"sel": True, "filter": False}))
        self.assertFalse(ev("sel and not filter", {"sel": True, "filter": True}))

    def test_them_skips_underscore_identifiers(self):
        self.assertTrue(ev("all of them", {"a": True, "b": True, "_helper": False}))

    def test_n_of(self):
        truth = {"s1": True, "s2": False, "s3": True}
        self.assertTrue(ev("2 of s*", truth))
        self.assertFalse(ev("3 of s*", truth))
        self.assertTrue(ev("1 of s*", truth))
        self.assertFalse(ev("all of s*", truth))

    def test_unknown_identifier(self):
        with self.assertRaises(ConditionError):
            ev("missing", {"a": True})

    def test_pattern_with_no_match(self):
        with self.assertRaises(ConditionError):
            ev("1 of nope_*", {"a": True})


class DifferentialTests(unittest.TestCase):
    """Random conditions: our parser+compiler against Python's own evaluation."""

    NAMES = ["sel", "sel_a", "sel_b", "filter", "filter_x", "kw"]

    def random_expr(self, rng: random.Random, depth: int) -> tuple[str, str]:
        """Return (sigma_text, python_text) for one random expression."""
        if depth == 0 or rng.random() < 0.25:
            if rng.random() < 0.2:
                count = rng.choice(["1", "all", "2"])
                pattern = rng.choice(["sel*", "filter*", "them"])
                pool = {
                    "sel*": [n for n in self.NAMES if n.startswith("sel")],
                    "filter*": [n for n in self.NAMES if n.startswith("filter")],
                    "them": self.NAMES,
                }[pattern]
                if count == "all":
                    py = "(" + " and ".join(pool) + ")"
                else:
                    py = f"(sum([{', '.join(pool)}]) >= {count})"
                return f"{count} of {pattern}", py
            name = rng.choice(self.NAMES)
            return name, name
        kind = rng.choice(["and", "or", "not", "paren"])
        if kind == "not":
            s, p = self.random_expr(rng, depth - 1)
            return f"{rng.choice(['not', 'NOT', 'Not'])} ({s})", f"(not ({p}))"
        if kind == "paren":
            s, p = self.random_expr(rng, depth - 1)
            return f"({s})", f"({p})"
        a_s, a_p = self.random_expr(rng, depth - 1)
        b_s, b_p = self.random_expr(rng, depth - 1)
        op = rng.choice([kind, kind.upper()])
        # Wrap both sides so Python's precedence and Sigma's cannot diverge
        # through the rendering, only through our parser.
        return f"({a_s}) {op} ({b_s})", f"({a_p}) {kind} ({b_p})"

    def test_random_conditions_agree_with_python(self):
        rng = random.Random(1337)
        for _ in range(600):
            sigma_text, py_text = self.random_expr(rng, 4)
            truth = {n: rng.random() < 0.5 for n in self.NAMES}
            expected = bool(eval(py_text, {"sum": sum}, dict(truth)))  # noqa: S307 (test oracle)
            with self.subTest(cond=sigma_text, truth=truth):
                self.assertEqual(ev(sigma_text, truth), expected)

    def test_unparenthesised_chains_follow_precedence(self):
        rng = random.Random(7)
        for _ in range(400):
            names = [rng.choice(self.NAMES) for _ in range(rng.randint(2, 6))]
            ops = [rng.choice(["and", "or"]) for _ in range(len(names) - 1)]
            negs = [rng.random() < 0.3 for _ in names]
            parts = [("not " if n else "") + name for name, n in zip(names, negs)]
            text = parts[0] + "".join(f" {o} {p}" for o, p in zip(ops, parts[1:]))
            truth = {n: rng.random() < 0.5 for n in self.NAMES}
            expected = bool(eval(text, {}, dict(truth)))  # noqa: S307 (Python shares Sigma precedence)
            with self.subTest(cond=text):
                self.assertEqual(ev(text, truth), expected)


if __name__ == "__main__":
    unittest.main()
