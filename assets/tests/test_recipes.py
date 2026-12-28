"""Tests for the RetailStack Phase A recipe compiler/simulator (synthetic only)."""

from __future__ import annotations

import copy
import dataclasses
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "assets"))

from rs_assets import (  # noqa: E402
    ALLOWED_ALIGNMENTS,
    MAX_BUNDLE_BYTES,
    MAX_PATTERN_OFFSET,
    MAX_RECIPES,
    MAX_SCALAR_BYTES,
    MAX_TEXT_BYTES,
    RECIPE_FORMAT,
    Receipt,
    RecipeRefusal,
    ScalarRecipe,
    TextRecipe,
    apply_scalar,
    apply_text,
    compile_bundle,
    compile_recipe,
    joaat,
    restore,
)


def text_dict(**over):
    base = {
        "name": "label_short",
        "kind": "text_in_place",
        "label": "TEST_LABEL",
        "old": "Stock label",
        "new": "Short",
    }
    base.update(over)
    return base


def scalar_dict(**over):
    base = {
        "name": "mass_patch",
        "kind": "scalar_patch",
        "pattern_hex": "deadbeef",
        "pattern_offset": 4,
        "old_hex": "0000c842",
        "new_hex": "0000a042",
        "alignment": 4,
        "permissions": "rw",
        "expected_matches": 1,
    }
    base.update(over)
    return base


def bundle(*recipes):
    return {"format": RECIPE_FORMAT, "recipes": list(recipes)}


class RefusalMixin:
    def assertRefusal(self, code, fn, *args, **kwargs):
        with self.assertRaises(RecipeRefusal) as ctx:
            fn(*args, **kwargs)
        self.assertEqual(ctx.exception.code, code, str(ctx.exception))
        return ctx.exception


class JoaatTests(unittest.TestCase):
    def test_known_vector(self):
        self.assertEqual(joaat("adder"), 0xB779A091)

    def test_case_insensitive(self):
        self.assertEqual(joaat("Adder"), joaat("ADDER"))
        self.assertEqual(joaat("adder"), joaat("adder"))


class CompileTextTests(RefusalMixin, unittest.TestCase):
    def test_label_only_computes_hash(self):
        recipe = compile_recipe(text_dict())
        self.assertIsInstance(recipe, TextRecipe)
        self.assertEqual(recipe.name, "label_short")
        self.assertEqual(recipe.label, "TEST_LABEL")
        self.assertEqual(recipe.label_hash, joaat("TEST_LABEL"))
        self.assertEqual(recipe.old_bytes, b"Stock label")
        self.assertEqual(recipe.new_bytes, b"Short")
        self.assertEqual(recipe.kind, "text_in_place")

    def test_hash_only_and_matching_pair(self):
        h = joaat("TEST_LABEL")
        r1 = compile_recipe(text_dict(label_hash=h))
        self.assertEqual(r1.label_hash, h)
        r2 = compile_recipe(text_dict(label_hash=h, label="TEST_LABEL"))
        self.assertEqual(r2.label_hash, h)

    def test_hash_mismatch_refused(self):
        self.assertRefusal("CHECK_FAILED", compile_recipe, text_dict(label_hash=joaat("TEST_LABEL") ^ 1))

    def test_old_is_optional_and_new_can_be_empty(self):
        r = compile_recipe(text_dict(old="", new=""))
        self.assertEqual(r.old_bytes, b"")
        self.assertEqual(r.new_bytes, b"")
        r2 = compile_recipe({k: v for k, v in text_dict().items() if k != "old"})
        self.assertIsNone(r2.old_bytes)
        r3 = compile_recipe({k: v for k, v in text_dict().items() if k != "old"} | {"new": ""})
        self.assertEqual(r3.new_bytes, b"")

    def test_longer_new_refused_at_compile(self):
        self.assertRefusal("TOO_LONG", compile_recipe, text_dict(new="Stock label plus more"))

    def test_utf8_byte_length_used(self):
        # "é" is 2 UTF-8 bytes, so it does not fit a 1-byte old slot.
        self.assertRefusal("TOO_LONG", compile_recipe, text_dict(old="a", new="é"))
        ok = compile_recipe(text_dict(old="ab", new="é"))
        self.assertEqual(ok.new_bytes, b"\xc3\xa9")

    def test_text_refusals(self):
        self.assertRefusal("UNSAFE_VALUE", compile_recipe, text_dict(new="a\u0000b"))
        self.assertRefusal("UNSAFE_VALUE", compile_recipe, text_dict(old="a\u0000b", new="a"))
        self.assertRefusal("TOO_LONG", compile_recipe, text_dict(new="x" * (MAX_TEXT_BYTES + 1)))
        self.assertRefusal("SCHEMA", compile_recipe, text_dict(name="BadName"))
        self.assertRefusal("SCHEMA", compile_recipe, text_dict(name="x" * 65))
        self.assertRefusal("SCHEMA", compile_recipe, text_dict(label="has space"))
        self.assertRefusal("SCHEMA", compile_recipe, text_dict(label="x" * 65))
        self.assertRefusal("SCHEMA", compile_recipe, text_dict(label_hash=True))
        self.assertRefusal("SCHEMA", compile_recipe, text_dict(label_hash=2**32))
        self.assertRefusal("SCHEMA", compile_recipe, text_dict(label_hash=-1))
        self.assertRefusal("SCHEMA", compile_recipe, text_dict(new=7))
        self.assertRefusal("SCHEMA", compile_recipe, text_dict(old=None))
        missing = text_dict()
        del missing["new"]
        self.assertRefusal("SCHEMA", compile_recipe, missing)
        no_label = text_dict()
        del no_label["label"]
        self.assertRefusal("SCHEMA", compile_recipe, no_label)
        self.assertRefusal("UNKNOWN_FIELD", compile_recipe, text_dict(extra=1))
        self.assertRefusal("SCHEMA", compile_recipe, text_dict(kind="text_other"))
        self.assertRefusal("SCHEMA", compile_recipe, [])
        self.assertRefusal("BAD_JSON", compile_recipe, text_dict(new="\ud800"))

    def test_compiled_recipe_is_frozen(self):
        r = compile_recipe(text_dict())
        with self.assertRaises(dataclasses.FrozenInstanceError):
            r.name = "other"  # type: ignore[misc]


class CompileScalarTests(RefusalMixin, unittest.TestCase):
    def test_valid_scalar(self):
        r = compile_recipe(scalar_dict())
        self.assertIsInstance(r, ScalarRecipe)
        self.assertEqual(r.pattern, bytes.fromhex("deadbeef"))
        self.assertEqual(r.pattern_offset, 4)
        self.assertEqual(r.old, bytes.fromhex("0000c842"))
        self.assertEqual(r.new, bytes.fromhex("0000a042"))
        self.assertEqual(r.alignment, 4)
        self.assertEqual(r.permissions, "rw")
        self.assertEqual(r.expected_matches, 1)
        self.assertEqual(r.kind, "scalar_patch")

    def test_alignment_values_and_uppercase_hex(self):
        for alignment in ALLOWED_ALIGNMENTS:
            r = compile_recipe(scalar_dict(alignment=alignment, old_hex="AABB", new_hex="CCDD"))
            self.assertEqual(r.alignment, alignment)
            self.assertEqual(r.old, b"\xaa\xbb")

    def test_scalar_refusals(self):
        self.assertRefusal("SCHEMA", compile_recipe, scalar_dict(pattern_hex=""))
        self.assertRefusal("SCHEMA", compile_recipe, scalar_dict(pattern_hex="abc"))
        self.assertRefusal("SCHEMA", compile_recipe, scalar_dict(pattern_hex="zz"))
        self.assertRefusal("SCHEMA", compile_recipe, scalar_dict(pattern_hex="00" * 65))
        self.assertRefusal("SCHEMA", compile_recipe, scalar_dict(old_hex=""))
        self.assertRefusal("SCHEMA", compile_recipe, scalar_dict(old_hex="00" * (MAX_SCALAR_BYTES + 1),
                                                                new_hex="00" * (MAX_SCALAR_BYTES + 1)))
        self.assertRefusal("SCHEMA", compile_recipe, scalar_dict(old_hex="00", new_hex="0000"))
        self.assertRefusal("SCHEMA", compile_recipe, scalar_dict(alignment=3))
        self.assertRefusal("SCHEMA", compile_recipe, scalar_dict(alignment=16))
        self.assertRefusal("SCHEMA", compile_recipe, scalar_dict(alignment=True))
        self.assertRefusal("PERMISSION_DENIED", compile_recipe, scalar_dict(permissions="ro"))
        self.assertRefusal("PERMISSION_DENIED", compile_recipe, scalar_dict(permissions="rwx"))
        self.assertRefusal("SCHEMA", compile_recipe, scalar_dict(expected_matches=2))
        self.assertRefusal("SCHEMA", compile_recipe, scalar_dict(expected_matches=True))
        self.assertRefusal("SCHEMA", compile_recipe, scalar_dict(pattern_offset=-1))
        self.assertRefusal("SCHEMA", compile_recipe, scalar_dict(pattern_offset=MAX_PATTERN_OFFSET + 1))
        self.assertRefusal("SCHEMA", compile_recipe, scalar_dict(pattern_offset=False))
        self.assertRefusal("UNKNOWN_FIELD", compile_recipe, scalar_dict(extra="x"))
        for key in ("pattern_hex", "pattern_offset", "old_hex", "new_hex", "alignment",
                    "permissions", "expected_matches"):
            bad = scalar_dict()
            del bad[key]
            self.assertRefusal("SCHEMA", compile_recipe, bad)


class CompileBundleTests(RefusalMixin, unittest.TestCase):
    def test_bundle_from_json_text_bytes_and_dict(self):
        obj = bundle(text_dict(), scalar_dict(name="second", pattern_hex="cafebabe"))
        text = json.dumps(obj)
        for raw in (text, text.encode("utf-8"), obj):
            compiled = compile_bundle(raw)
            self.assertEqual(compiled.format, RECIPE_FORMAT)
            self.assertEqual(compiled.names, ("label_short", "second"))
            self.assertEqual(len(compiled.recipes), 2)
        original = copy.deepcopy(obj)
        compile_bundle(obj)
        self.assertEqual(obj, original)

    def test_duplicate_name_refused(self):
        self.assertRefusal("DUPLICATE_NAME", compile_bundle, bundle(text_dict(), scalar_dict(name="label_short")))

    def test_dict_bundle_rejects_non_json_values_and_cycles(self):
        self.assertRefusal("SCHEMA", compile_bundle, {"format": RECIPE_FORMAT, "recipes": [{"x": b"y"}]})
        self.assertRefusal("BAD_JSON", compile_bundle, {"format": RECIPE_FORMAT, "recipes": [{"x": 10 ** 5000}]})
        cyclic = {"format": RECIPE_FORMAT, "recipes": []}
        cyclic["self"] = cyclic
        self.assertRefusal("BAD_JSON", compile_bundle, cyclic)
        cyclic_list: list = []
        cyclic_list.append(cyclic_list)
        self.assertRefusal("BAD_JSON", compile_bundle, {"format": RECIPE_FORMAT, "recipes": cyclic_list})

    def test_deeply_nested_recipe_is_refused(self):
        deep: dict = {}
        cur = deep
        for _ in range(2000):
            nxt = {}
            cur["x"] = nxt
            cur = nxt
        self.assertRefusal("BAD_JSON", compile_recipe, deep)
        self.assertRefusal("BAD_JSON", compile_bundle, bundle(deep))

    def test_dict_bundle_respects_byte_cap(self):
        recipes = [text_dict(name=f"r{i:02d}", old="a" * 512, new="b" * 512) for i in range(MAX_RECIPES)]
        obj = bundle(*recipes)
        raw = json.dumps(obj, separators=(",", ":")).encode("utf-8")
        self.assertGreater(len(raw), MAX_BUNDLE_BYTES)
        self.assertRefusal("TOO_LARGE", compile_bundle, obj)
        self.assertRefusal("TOO_LARGE", compile_bundle, raw)

    def test_boundary_values_accepted(self):
        r = compile_recipe(text_dict(name="a" * 64, old="a" * MAX_TEXT_BYTES, new="b" * MAX_TEXT_BYTES))
        self.assertEqual(len(r.new_bytes), MAX_TEXT_BYTES)
        s = compile_recipe(scalar_dict(pattern_hex="ab" * 64, old_hex="00" * MAX_SCALAR_BYTES,
                                       new_hex="ff" * MAX_SCALAR_BYTES))
        self.assertEqual(len(s.pattern), 64)
        objs = [text_dict(name=f"r{i}") for i in range(MAX_RECIPES)]
        self.assertEqual(len(compile_bundle(bundle(*objs)).recipes), MAX_RECIPES)

    def test_bundle_shape_refusals(self):
        self.assertRefusal("SCHEMA", compile_bundle, bundle())
        self.assertRefusal("SCHEMA", compile_bundle, {"format": "rs-recipe/2", "recipes": [text_dict()]})
        self.assertRefusal("SCHEMA", compile_bundle, {"format": RECIPE_FORMAT, "recipes": "nope"})
        self.assertRefusal("UNKNOWN_FIELD", compile_bundle, {"format": RECIPE_FORMAT, "recipes": [text_dict()],
                                                             "extra": True})
        self.assertRefusal("SCHEMA", compile_bundle, {"recipes": [text_dict()]})
        self.assertRefusal("SCHEMA", compile_bundle, [])
        too_many = [text_dict(name=f"r{i}") for i in range(MAX_RECIPES + 1)]
        self.assertRefusal("SCHEMA", compile_bundle, bundle(*too_many))
        self.assertRefusal("TOO_LARGE", compile_bundle, b" " * (MAX_BUNDLE_BYTES + 1))

    def test_bad_json_refusals(self):
        good = json.dumps(bundle(text_dict()))
        self.assertRefusal("BAD_JSON", compile_bundle, b"\xef\xbb\xbf" + good.encode())
        self.assertRefusal("BAD_JSON", compile_bundle, good[:-1])
        self.assertRefusal("BAD_JSON", compile_bundle, good + " trailing")
        self.assertRefusal("BAD_JSON", compile_bundle, '{"format":"rs-recipe/1","format":"rs-recipe/1","recipes":[]}')
        self.assertRefusal("BAD_JSON", compile_bundle, b"\xff\xfe")
        self.assertRefusal("BAD_JSON", compile_bundle, '{"format":"rs-recipe/1","recipes":NaN}')
        self.assertRefusal("BAD_JSON", compile_bundle, '{"format":"rs-recipe/1","recipes":Infinity}')
        self.assertRefusal("BAD_JSON", compile_bundle, '{"format":"rs-recipe/1","recipes":[{"x":"\\ud800"}]}')
        self.assertRefusal("BAD_JSON", compile_bundle, {"format": RECIPE_FORMAT, "recipes": float("nan")})


class TextApplyTests(RefusalMixin, unittest.TestCase):
    def test_apply_shorter_pads_and_restore_exact(self):
        recipe = compile_recipe(text_dict(old="Stock label", new="Short"))
        buf = bytearray(b"PRE|Stock label\x00|POST")
        before = bytes(buf)
        receipt = apply_text(buf, recipe, offset=4)
        self.assertIsInstance(receipt, Receipt)
        self.assertEqual(receipt.kind, "text_in_place")
        self.assertEqual(receipt.offset, 4)
        self.assertEqual(receipt.label_hash, joaat("TEST_LABEL"))
        # "Short" + NUL + zero padding to the old 12-byte region (11 chars + NUL).
        self.assertEqual(bytes(buf[4:16]), b"Short\x00" + b"\x00" * 6)
        self.assertEqual(bytes(buf[:4]), b"PRE|")
        self.assertEqual(bytes(buf[16:]), b"|POST")
        restore(buf, receipt)
        self.assertEqual(bytes(buf), before)

    def test_apply_same_length_and_empty_new(self):
        r = compile_recipe(text_dict(old="Stock label", new="Short label"))
        buf = bytearray(b"..Stock label\x00..")
        receipt = apply_text(buf, r, offset=2)
        self.assertEqual(bytes(buf), b"..Short label\x00..")
        restore(buf, receipt)
        self.assertEqual(bytes(buf), b"..Stock label\x00..")

        empty = compile_recipe(text_dict(old="Stock", new=""))
        buf2 = bytearray(b"Stock\x00tail")
        rec = apply_text(buf2, empty, offset=0)
        self.assertEqual(bytes(buf2), b"\x00\x00\x00\x00\x00\x00tail")
        restore(buf2, rec)
        self.assertEqual(bytes(buf2), b"Stock\x00tail")

    def test_apply_old_optional_uses_buffer_length(self):
        recipe = compile_recipe({k: v for k, v in text_dict().items() if k not in ("old", "new")} | {"new": "New"})
        buf = bytearray(b"Stock label\x00")
        rec = apply_text(buf, recipe, offset=0)
        self.assertEqual(bytes(buf[:12]), b"New\x00" + b"\x00" * 8)
        restore(buf, rec)
        self.assertEqual(bytes(buf), b"Stock label\x00")

    def test_apply_length_check_without_old(self):
        recipe = compile_recipe({k: v for k, v in text_dict().items() if k not in ("old", "new")}
                                | {"new": "Much longer text"})
        buf = bytearray(b"Stock\x00")
        self.assertRefusal("TOO_LONG", apply_text, buf, recipe, offset=0)
        self.assertEqual(bytes(buf), b"Stock\x00")

    def test_old_text_mismatch_refused(self):
        recipe = compile_recipe(text_dict(old="Stock label", new="Short"))
        buf = bytearray(b"Stock lbl\x00")
        self.assertRefusal("CHECK_FAILED", apply_text, buf, recipe, offset=0)
        self.assertEqual(bytes(buf), b"Stock lbl\x00")

    def test_slot_bounds_and_missing_nul(self):
        recipe = compile_recipe({k: v for k, v in text_dict().items() if k not in ("old", "new")}
                                | {"new": "Short"})
        buf = bytearray(b"Stock label\x00")
        self.assertRefusal("OUT_OF_BOUNDS", apply_text, buf, recipe, offset=-1)
        self.assertRefusal("OUT_OF_BOUNDS", apply_text, buf, recipe, offset=len(buf))
        self.assertRefusal("BAD_TARGET", apply_text, buf, recipe, offset=0, slot_length=2)
        self.assertRefusal("OUT_OF_BOUNDS", apply_text, buf, recipe, offset=0, slot_length=999)
        self.assertRefusal("OUT_OF_BOUNDS", apply_text, buf, recipe, offset=0, slot_length=0)
        self.assertRefusal("BAD_TARGET", apply_text, bytearray(b"no terminator"), recipe, offset=4)
        self.assertRefusal("BAD_TARGET", apply_text, bytearray(b"x" * (MAX_TEXT_BYTES + 1)), recipe, offset=0)
        # A slot that ends before the NUL is refused even when the buffer has a NUL later.
        buf2 = bytearray(b"Stock label\x00")
        self.assertRefusal("BAD_TARGET", apply_text, buf2, recipe, offset=0, slot_length=5)
        # A NUL inside the bounded slot is accepted.
        rec = apply_text(buf2, recipe, offset=0, slot_length=len(buf2))
        self.assertEqual(bytes(buf2), b"Short\x00" + b"\x00" * 6)
        restore(buf2, rec)

    def test_apply_text_bad_inputs(self):
        recipe = compile_recipe(text_dict())
        buf = bytearray(b"Stock label\x00")
        self.assertRefusal("RECIPE_TYPE", apply_text, buf, compile_recipe(scalar_dict()), offset=0)
        self.assertRefusal("BAD_BUFFER", apply_text, b"Stock label\x00", recipe, offset=0)
        self.assertRefusal("BAD_BUFFER", apply_text, memoryview(b"Stock label\x00"), recipe, offset=0)
        self.assertRefusal("BAD_BUFFER", apply_text, b"Stock label\x00".decode(), recipe, offset=0)
        released = memoryview(bytearray(b"Stock label\x00"))
        released.release()
        self.assertRefusal("BAD_BUFFER", apply_text, released, recipe, offset=0)

    def test_writable_memoryview_supported(self):
        recipe = compile_recipe(text_dict())
        backing = bytearray(b"Stock label\x00")
        view = memoryview(backing)
        rec = apply_text(view, recipe, offset=0)
        self.assertEqual(bytes(backing[:5]), b"Short")
        restore(view, rec)
        self.assertEqual(bytes(backing), b"Stock label\x00")

    def test_direct_text_recipe_is_revalidated(self):
        buf = bytearray(b"Stock\x00")
        bad = TextRecipe(name="bad", label=None, label_hash=1, old_bytes=None,
                         new_bytes=b"a\x00b")
        self.assertRefusal("UNSAFE_VALUE", apply_text, buf, bad, offset=0)
        self.assertEqual(bytes(buf), b"Stock\x00")
        bad_label = TextRecipe(name="bad", label="X", label_hash=1, old_bytes=None,
                               new_bytes=b"a")
        self.assertRefusal("CHECK_FAILED", apply_text, buf, bad_label, offset=0)
        too_long = TextRecipe(name="bad", label=None, label_hash=1, old_bytes=b"a",
                              new_bytes=b"bb")
        self.assertRefusal("TOO_LONG", apply_text, buf, too_long, offset=0)
        self.assertEqual(bytes(buf), b"Stock\x00")


class ScalarApplyTests(RefusalMixin, unittest.TestCase):
    def make_buf(self):
        # Match starts at 4; target is match+4 = 8 (aligned to 4).
        return bytearray(b"ABCD" + bytes.fromhex("deadbeef") + bytes.fromhex("0000c842") + b"TAIL")

    def test_apply_changes_only_target_and_restore(self):
        recipe = compile_recipe(scalar_dict())
        buf = self.make_buf()
        before = bytes(buf)
        receipt = apply_scalar(buf, recipe)
        self.assertEqual(receipt.kind, "scalar_patch")
        self.assertEqual(receipt.offset, 8)
        self.assertEqual(receipt.alignment, 4)
        self.assertEqual(bytes(buf[8:12]), bytes.fromhex("0000a042"))
        self.assertEqual(bytes(buf[:8]), before[:8])
        self.assertEqual(bytes(buf[12:]), before[12:])
        restore(buf, receipt)
        self.assertEqual(bytes(buf), before)

    def test_match_count_refusals(self):
        recipe = compile_recipe(scalar_dict())
        self.assertRefusal("MATCH_COUNT", apply_scalar, bytearray(b"nothing here"), recipe)
        twice = self.make_buf() + self.make_buf()
        self.assertRefusal("MATCH_COUNT", apply_scalar, twice, recipe)
        # Overlapping matches count too: "aaaa" in "aaaaa" is two matches.
        overlap = compile_recipe(scalar_dict(pattern_hex="61616161", pattern_offset=4, old_hex="61",
                                             new_hex="62", alignment=1))
        self.assertRefusal("MATCH_COUNT", apply_scalar, bytearray(b"aaaaa"), overlap)

    def test_wrong_old_refused(self):
        recipe = compile_recipe(scalar_dict())
        buf = bytearray(b"ABCD" + bytes.fromhex("deadbeef") + bytes.fromhex("0000c842") + b"TAIL")
        buf[8:12] = b"\x00\x00\x00\x00"
        self.assertRefusal("CHECK_FAILED", apply_scalar, buf, recipe)
        self.assertEqual(bytes(buf[8:12]), b"\x00\x00\x00\x00")

    def test_alignment_and_base_address(self):
        recipe = compile_recipe(scalar_dict())
        unaligned = bytearray(b"ABC" + bytes.fromhex("deadbeef") + bytes.fromhex("0000c842"))
        self.assertRefusal("ALIGNMENT", apply_scalar, unaligned, recipe)
        # Add a base address that shifts the target off alignment.
        aligned = self.make_buf()
        self.assertRefusal("ALIGNMENT", apply_scalar, aligned, recipe, base_address=1)
        rec = apply_scalar(aligned, recipe, base_address=4)
        self.assertEqual(bytes(aligned[8:12]), bytes.fromhex("0000a042"))
        restore(aligned, rec)

    def test_permissions_refused(self):
        recipe = compile_recipe(scalar_dict())
        for perm in ("ro", "rwx", "rx", "", "RW"):
            buf = self.make_buf()
            before = bytes(buf)
            self.assertRefusal("PERMISSION_DENIED", apply_scalar, buf, recipe, permissions=perm)
            self.assertEqual(bytes(buf), before)

    def test_out_of_bounds_and_bad_inputs(self):
        recipe = compile_recipe(scalar_dict(pattern_hex="deadbeef", pattern_offset=MAX_PATTERN_OFFSET))
        buf = self.make_buf()
        self.assertRefusal("OUT_OF_BOUNDS", apply_scalar, buf, recipe)
        good = compile_recipe(scalar_dict())
        self.assertRefusal("RECIPE_TYPE", apply_scalar, self.make_buf(), compile_recipe(text_dict()))
        self.assertRefusal("BAD_BUFFER", apply_scalar, b"ABCDdeadbeef\x00\x00\xc8\x42", good)
        self.assertRefusal("BAD_BUFFER", apply_scalar, self.make_buf().decode("latin-1"), good)
        self.assertRefusal("OUT_OF_BOUNDS", apply_scalar, self.make_buf(), good, base_address=-1)
        self.assertRefusal("OUT_OF_BOUNDS", apply_scalar, self.make_buf(), good, base_address=True)
        released = memoryview(self.make_buf())
        released.release()
        self.assertRefusal("BAD_BUFFER", apply_scalar, released, good)

    def test_many_matches_refused(self):
        recipe = compile_recipe(scalar_dict(pattern_hex="61", pattern_offset=4, old_hex="61",
                                            new_hex="62", alignment=1))
        self.assertRefusal("MATCH_COUNT", apply_scalar, bytearray(b"a" * 20000), recipe)

    def test_direct_scalar_recipe_is_revalidated(self):
        good = dict(name="x", pattern=b"a", pattern_offset=0, old=b"a", new=b"a", alignment=1)
        buf = bytearray(b"abc")
        self.assertRefusal("SCHEMA", apply_scalar, buf, ScalarRecipe(**{**good, "new": b"bb"}))
        self.assertEqual(bytes(buf), b"abc")
        self.assertRefusal("SCHEMA", apply_scalar, buf, ScalarRecipe(**{**good, "alignment": 0}))
        self.assertRefusal("PERMISSION_DENIED", apply_scalar, buf, ScalarRecipe(**{**good, "permissions": "ro"}))
        self.assertRefusal("SCHEMA", apply_scalar, buf, ScalarRecipe(**{**good, "expected_matches": 2}))
        self.assertEqual(bytes(buf), b"abc")

    def test_apply_scalar_with_custom_base_and_padding(self):
        recipe = compile_recipe(scalar_dict(pattern_hex="deadbeef", pattern_offset=0,
                                            old_hex="deadbeef", new_hex="cafebabe", alignment=2))
        buf = bytearray(b"X" + bytes.fromhex("deadbeef") + b"Y")
        rec = apply_scalar(buf, recipe, base_address=1)  # target 1 + 1 = 2, aligned to 2
        self.assertEqual(bytes(buf), b"X" + bytes.fromhex("cafebabe") + b"Y")
        restore(buf, rec)
        self.assertEqual(bytes(buf), b"X" + bytes.fromhex("deadbeef") + b"Y")


class RestoreTests(RefusalMixin, unittest.TestCase):
    def test_restore_refuses_if_target_changed(self):
        text_recipe = compile_recipe(text_dict())
        buf = bytearray(b"Stock label\x00")
        receipt = apply_text(buf, text_recipe, offset=0)
        buf[0] ^= 0x01
        self.assertRefusal("STATE", restore, buf, receipt)
        self.assertNotEqual(bytes(buf[:5]), receipt.replacement[:5])
        # Restore already-restored receipt is also refused.
        buf2 = bytearray(b"Stock label\x00")
        rec2 = apply_text(buf2, text_recipe, offset=0)
        restore(buf2, rec2)
        self.assertRefusal("STATE", restore, buf2, rec2)

    def test_restore_bounds_and_bad_receipt(self):
        buf = bytearray(b"short")
        good = Receipt(name="r", kind="scalar_patch", offset=0, original=b"ab", replacement=b"cd", alignment=1)
        self.assertRefusal("OUT_OF_BOUNDS", restore, buf, dataclasses.replace(good, offset=-1))
        self.assertRefusal("OUT_OF_BOUNDS", restore, buf, dataclasses.replace(good, offset=4))
        self.assertRefusal("SCHEMA", restore, buf, dataclasses.replace(good, kind="other"))
        self.assertRefusal("SCHEMA", restore, buf, dataclasses.replace(good, original=b"", replacement=b""))
        self.assertRefusal("SCHEMA", restore, buf, dataclasses.replace(good, original=b"a", replacement=b"bc"))
        self.assertRefusal("SCHEMA", restore, buf, "not a receipt")
        self.assertRefusal("BAD_BUFFER", restore, b"bytes", good)
        released = memoryview(bytearray(b"short"))
        released.release()
        self.assertRefusal("BAD_BUFFER", restore, released, good)

    def test_restore_scalar_roundtrip(self):
        recipe = compile_recipe(scalar_dict())
        buf = bytearray(b"ABCD" + bytes.fromhex("deadbeef") + bytes.fromhex("0000c842") + b"TAIL")
        before = bytes(buf)
        receipt = apply_scalar(buf, recipe)
        restore(buf, receipt)
        self.assertEqual(bytes(buf), before)


if __name__ == "__main__":
    unittest.main(verbosity=2)
