---
name: zkit-fold-units
description: Fold split units that are one translation unit back into one source file in a matching decomp (GameCube CodeWarrior or Switch clang) - find the folds the original proves, merge their sources, prove the merge compiles identically, apply in one rebuild and keep only what verifies. Use for fold, merge, unit-boundary or splits cleanup work, or when `zkit units --check` lists folds.
---

# Fold units

An early split cuts one source file into several units wherever the evidence stopped: a literal pool, a static, a
switch table or an inline copy that two units share; a class's methods across three address-named files. Each part
then carries private prototypes and copies of what the others define. A fold puts them back. It is not done until
the tree builds, nothing matched is lost and the folded unit links. The rules are `zkit contract decomp`; this is
the loop.

1. **Plan.** `zkit fold plan [unit...]` groups adjacent units the original joins:
   - data evidence from `units --check` (one literal-pool copy or one static used by both);
   - class contiguity: a function or datum one part's code alone references, with a shared class, a file-local
     scope or two placeholder names to tie the pair;
   - every unit between two parts, since a translation unit's code is contiguous.

   The same evidence also cuts: a literal duplicated across parts, two static initializers, a CodeWarrior part
   that ends with its own `__sinit`, a vtable followed by another part's data. The cut falls on the weakest link.
   Each group gets a status:
   - `READY`: can be checked.
   - `TWO-FILES`: the original says two files. Leave it.
   - `FOREIGN`: another unit's data sits inside the union. Look at it first.
   - `NO-SOURCE` / `LIBRARY`: not foldable here.
2. **Check outside the tree.** `zkit fold check [unit...]` merges each READY group's sources (verbatim, includes
   joined, repeats dropped, written in reverse for deferred inlining), compiles it with every distinct command of
   its parts under the folded unit's file name, and compares every function of every part with the original.
   - `CLEAN`: identical; apply it.
   - `COMPILE`: the error names the line. "the parts disagree on the type of X" means two parts declare one
     name differently. Retype one by the evidence (`zkit xrefs`, `zkit data`), then hand the fixed file in with
     `zkit fold apply --parts A B --into A --source merged.cpp`.
   - `REGRESSED`: the folded unit compiles different code: inline order, a literal pool, a register. The parts may
     be two files after all. Read `lost` before forcing anything.
   - `FLAGS`: the parts compile with different commands, and only one of them can be right. Prove which one with
     `zkit try --unit`.
   - `DATA`: the parts are linked and the code is identical, but the merge's data is not the original's over the
     folded range. It may not fit, it may leave bytes out, or it may order pooled constants differently. Linked, it
     would shift or change the image. The message names the section and the first differing address.

   The planned extension (data no unit claims that only the group uses) is cut back to what the merge defines. A
   class table no source emits yet stays where it is. The merged files stay under `build/zkit-fold/<group>/` for
   reading.
3. **Apply in one rebuild.** `zkit fold apply` takes every CLEAN group from the last check (`--groups` to pick).
   It folds the splits, the project's unit lists and per-unit settings (the target's `fold` field, see the
   project file), writes the merged source and deletes the parts. Then it rebuilds once under the build lock and
   checks each fold in the report:
   - no exact function lost;
   - matched data not lower;
   - the unit still complete if its parts were complete.

   A fold the build fails on is set aside and the rest is rebuilt. The fold is named by the error, by a symbol the
   link lost, or by where the linked image starts to differ from the original: its first differing byte, or the
   gap where the linked symbols start to move. A fold that fails the checks is undone the
   same way. Each one comes back with its reason. Review the result like any change: `git diff --stat`, then the
   repo's banking gate.
4. **Link.** A folded unit takes its parts' place in the unit lists only when every part was listed. If that link
   fails, the fold is kept unlisted. A fold of exact parts that were not all linked may link now: check with
   `zkit unit --blocked` and list it through the repo's own linking step.
5. **Clean the result.** The merge keeps each part's text, so it keeps their private prototypes and `extern`
   copies too. Clean them up in this pass (`zkit-clean-source`): one declaration per name in the owner's header.

Work in lanes, not one fold at a time. One plan, one check and one apply cover the whole game: plan and check take
seconds to minutes, and apply rebuilds once per batch. Spend hand effort on `COMPILE` groups with a single named
disagreement, since those are one retype from clean. Leave `TWO-FILES` alone unless new evidence contradicts the
cut. Commit folds apart from other work, so a reviewer can read each merge as the parts' own text.

Finish with `zkit-finish`.
