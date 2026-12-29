# audio/env_adsr_f32@0.0.0

Sample-accurate 4-stage ADSR synthesizer envelope generator (`0=Idle, 1=Attack, 2=Decay, 3=Sustain, 4=Release`) with gate retrigger and release transitions, writing `count` float32 samples into `dst`, updating `state`, and returning `count`.
