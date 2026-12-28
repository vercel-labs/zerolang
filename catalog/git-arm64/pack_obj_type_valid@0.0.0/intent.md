# git-arm64/pack_obj_type_valid@0.0.0

Validate Git packfile entry object type code.

Returns `1` iff `t` is a valid Git packfile object type (`1`=commit, `2`=tree, `3`=blob, `4`=tag, `6`=OFS_DELTA, `7`=REF_DELTA; rejects `0`, reserved `5`, and `>= 8`), else `0`.
