# geom/bvh_build_sah@0.0.0

Builds an iterative 8-bin Surface Area Heuristic (SAH) BVH2 tree over an array of `tri_edge_v1` triangles, reordering triangles in place and emitting 32-byte `bvh2_node_v1` nodes into `nodes_out`. Enforces a maximum tree depth of 62 levels so traversal fits in a 64-entry stack.
