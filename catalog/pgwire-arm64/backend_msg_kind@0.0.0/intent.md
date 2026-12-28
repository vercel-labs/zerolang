# pgwire-arm64/backend_msg_kind@0.0.0

Classify PostgreSQL v3 backend wire message type byte.

Classifies PostgreSQL §55.7 backend message type tag: `1`=Auth(`R`), `2`=ReadyForQuery(`Z`), `3`=Row(`T`/`D`), `4`=CommandComplete(`C`), `5`=Error/Notice(`E`/`N`), `6`=ParameterStatus/BackendKeyData(`S`/`K`), else `0`.
