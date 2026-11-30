from pathlib import Path
from app.main import app
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

root = Path(__file__).resolve().parents[2] / "frontend"
app.router.routes = [route for route in app.router.routes if getattr(route, "path", None) != "/"]


@app.get("/")
def home():
    return FileResponse(root / "owner/index.html", headers={"Cache-Control": "no-store"})


app.mount("/owner", StaticFiles(directory=root / "owner"))
app.mount("/crypto", StaticFiles(directory=root / "crypto"))
