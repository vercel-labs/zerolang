# git-arm64/pack_obj_type_of@0.0.0

Extract 3-bit Git packfile entry object type from header byte 0.

Extracts the 3-bit Git packfile object type `(b0 >> 4) & 7` (`0..7`) from packfile entry header byte 0.
