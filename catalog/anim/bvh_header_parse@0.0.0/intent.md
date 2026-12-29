# anim/bvh_header_parse

Single-pass deterministic ASCII Biovision Hierarchy (`.bvh`) motion-capture header parser: validates `HIERARCHY` and `MOTION` sections, counts `ROOT`+`JOINT` nodes, sums total `CHANNELS`, parses `Frames`, and computes the exact byte offset of the first frame after `Frame Time:`. Pure integer leaf.
