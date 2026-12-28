# pgwire-arm64/tx_status_kind@0.0.0

Classify PostgreSQL ReadyForQuery transaction status byte.

Classifies PostgreSQL §55.7 ReadyForQuery transaction indicator: `1`=Idle (`I`), `2`=InTransaction (`T`), `3`=FailedTransaction (`E`), else `0`.
