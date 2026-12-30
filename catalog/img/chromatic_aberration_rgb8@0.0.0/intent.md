# img/chromatic_aberration_rgb8

Apply lateral radial chromatic aberration to one packed RGB8 scanline of `width` (`0..1024`) pixels around center `cx` with Q12 radial shift `shift_q12`: shifts R outward (`x + off`), keeps G centered (`x`), and shifts B inward (`x - off`) with clamp-to-edge.
