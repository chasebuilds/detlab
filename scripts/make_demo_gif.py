"""Build docs/img/demo.gif from the report screenshots (needs Pillow).

Screenshots come from headless Edge, one per report view:
  msedge --headless=new --virtual-time-budget=5000 --window-size=1280,1500 --screenshot=docs/img/<view>.png report.html#<view>
(the time budget lets the entrance animations finish; without it the first view is blurred)
"""

from pathlib import Path

from PIL import Image

IMG = Path(__file__).resolve().parents[1] / "docs" / "img"
VIEWS = ["overview", "matrix", "rules", "gaps"]
WIDTH, CROP_H = 960, 1080


def main() -> None:
    frames = []
    for v in VIEWS:
        im = Image.open(IMG / f"{v}.png").convert("RGB")
        im = im.crop((0, 0, im.width, min(im.height, round(CROP_H * im.width / WIDTH))))
        im = im.resize((WIDTH, round(im.height * WIDTH / im.width)), Image.LANCZOS)
        frames.append(im.quantize(colors=192, method=Image.Quantize.MEDIANCUT, dither=Image.Dither.NONE))
    frames[0].save(IMG / "demo.gif", save_all=True, append_images=frames[1:], duration=2600, loop=0, optimize=True)
    print(IMG / "demo.gif", (IMG / "demo.gif").stat().st_size)


if __name__ == "__main__":
    main()
