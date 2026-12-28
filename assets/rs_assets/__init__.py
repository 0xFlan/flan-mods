"""RetailStack Phase A host recipes (offline reference and simulator).

Host-only code. It never touches real game memory or game files. See
``assets/README.md`` for the recipe format and safety limits.
"""

from .recipes import (
    ALLOWED_ALIGNMENTS,
    MAX_BUNDLE_BYTES,
    MAX_PATTERN_BYTES,
    MAX_PATTERN_OFFSET,
    MAX_RECIPES,
    MAX_SCALAR_BYTES,
    MAX_TEXT_BYTES,
    RECIPE_FORMAT,
    Receipt,
    RecipeBundle,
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

__all__ = [
    "ALLOWED_ALIGNMENTS",
    "MAX_BUNDLE_BYTES",
    "MAX_PATTERN_BYTES",
    "MAX_PATTERN_OFFSET",
    "MAX_RECIPES",
    "MAX_SCALAR_BYTES",
    "MAX_TEXT_BYTES",
    "RECIPE_FORMAT",
    "Receipt",
    "RecipeBundle",
    "RecipeRefusal",
    "ScalarRecipe",
    "TextRecipe",
    "apply_scalar",
    "apply_text",
    "compile_bundle",
    "compile_recipe",
    "joaat",
    "restore",
]
