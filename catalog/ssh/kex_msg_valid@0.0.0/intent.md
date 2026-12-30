# ssh/kex_msg_valid@0.0.0

Return `1` if `m` (`0..255`) is an RFC 4253 SSH key-exchange message number (`20` KEXINIT, `21` NEWKEYS, or `30..49` KEX method-specific), else `0`.
