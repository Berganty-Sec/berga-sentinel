from pathlib import Path
import sys,zipfile
folder=Path(sys.argv[1]); wheels=list(folder.glob("berga_sentinel-*.whl"))
if len(wheels)!=1:raise SystemExit("Expected one project wheel")
with zipfile.ZipFile(wheels[0]) as archive:
    names=set(archive.namelist())
    required={"berga_sentinel/data/oui.csv", *{"berga_sentinel/backend/web/"+name for name in ("index.html","app.js","core.js","style.css")}}
    if not required<=names:raise SystemExit("Missing packaged resource")
    if any(name.endswith((".pem",".key",".sqlite",".db",".log")) for name in names):raise SystemExit("Forbidden operational artifact")
print("Wheel resource admission passed; runtime install compatibility remains separate")
