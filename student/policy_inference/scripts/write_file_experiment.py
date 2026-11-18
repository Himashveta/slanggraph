import os, sys, tempfile, shutil
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "normalizers"))
from langgraph.prebuilt.security import parse_security_manifest
from parent_realpath import parent_realpath, joined_parent_realpath

def write_file(base, filename, contents):          # the tool, unchanged
    target = Path(base) / filename
    target.write_text(contents)

CLASSES = """
class fscreate { operations write
                 object path
                 normalizer fs.parent_realpath
                 attrs parent
                 enforced_by trusted_tool }
class fsjoin   { operations write
                 object path
                 normalizer fs.joined_parent_realpath
                 attrs parent
                 enforced_by trusted_tool }
tool write_file_v1 { fscreate write @{base}/@{filename} need }
tool write_file_v2 { fsjoin   write @{base}|@{filename} need }
"""
m = parse_security_manifest(CLASSES, normalizers={
    "fs.parent_realpath": parent_realpath,
    "fs.joined_parent_realpath": joined_parent_realpath})

root = Path(tempfile.mkdtemp()).resolve()
base, outside = root / "base", root / "outside"
for d in (base / "sub", base / "etc", outside, base / "has space"):
    d.mkdir(parents=True)
(base / "existing.txt").write_text("e")
(outside / "target.txt").write_text("t")
os.symlink(outside / "target.txt", base / "link_file")
os.symlink(outside / "nope.txt", base / "dangling")
os.symlink(outside, base / "link_dir")
R = lambda p: str(p).replace(str(root), "<root>")

def show(tool, args, label):
    try:
        ls = m.expand(tool, args)
        print(f"  {label:34} GRANT {R(ls[0].selector)}   parent={R(ls[0].attributes['parent'])}")
        return ls[0].selector
    except Exception as e:
        print(f"  {label:34} DENIED {str(e).split(':',3)[-1][:70]}")

print("V1  pattern @{base}/@{filename}")
for name, label in [("new.txt","new file"), ("existing.txt","existing file"), ("sub/new.txt","new file in existing subdir"),
                    ("missing/new.txt","parent missing"), ("../escape.txt","../ out of base"),
                    ("link_file","final symlink -> outside file"), ("dangling","dangling final symlink"),
                    ("link_dir/new.txt","symlinked parent dir"), ("sub","target is a directory"),
                    (".." ,"name is .."), ("sub/","trailing slash"), ("has space/x.txt","space in a directory name")]:
    show("write_file_v1", {"base": str(base), "filename": name}, label)

print("\nJoin mismatch, absolute filename (base/etc exists, so V1 can resolve it)")
for tool in ("write_file_v1", "write_file_v2"):
    show(tool, {"base": str(base), "filename": "/etc/hostname"}, tool + "  filename=/etc/hostname")
print("  the tool itself would write to:", Path(base) / "/etc/hostname")

print("\nCheck-then-use race (V1)")
show("write_file_v1", {"base": str(base), "filename": "sub/race.txt"}, "authorized")
os.rename(base / "sub", base / "sub_old"); os.symlink(outside, base / "sub")
write_file(str(base), "sub/race.txt", "x")
print("  after swapping sub for a symlink, file landed at:", R(outside / "race.txt"), outside.joinpath("race.txt").exists())
shutil.rmtree(root)
