"""Location matching (paper Section 6.1, "Scoring")."""
import os
import re


def norm_fn(s):
    """Function name without parameter list and without `Contract.` or `Contract::` qualifiers, lower case."""
    s = (s or "").strip()
    s = re.sub(r"\(.*$", "", s, flags=re.S).strip()
    return re.split(r"::|\.", s)[-1].strip().lower()


def loc_match(warning, gt_file, gt_function):
    """True if the warning names the ground-truth location: the file base name equals the ground-truth file
    (case-insensitive) and the function equals one of the ground-truth functions (`a|b` lists alternatives, `n/a`
    accepts any function)."""
    f = os.path.basename(str(warning.get("consumer_file") or "").strip().replace("\\", "/"))
    if f.lower() != gt_file.strip().lower():
        return False
    alts = [a.strip().lower() for a in gt_function.split("|")]
    if "n/a" in alts:
        return True
    return norm_fn(str(warning.get("consumer_function") or "")) in [norm_fn(a) for a in alts]
