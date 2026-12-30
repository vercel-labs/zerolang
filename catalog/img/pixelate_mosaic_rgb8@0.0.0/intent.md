# img/pixelate_mosaic_rgb8

Apply 2D `B × B` (`1 <= B <= 64`) block mosaic pixelation over a `w × h` packed RGB8 image (`w * h <= npixels <= 1024`), replicating each tile center pixel `(min(bx + B/2, w-1), min(by + B/2, h-1))` across the tile.
