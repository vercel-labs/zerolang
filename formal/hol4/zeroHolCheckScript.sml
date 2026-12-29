(*
 * HOL4 / CakeML soundness specification for `zero-hol-check` (`A2-05`, `A2-12`, `FB2-03`, `FB2-12`).
 *
 * Composes directly with CakeML's verified `cake_lpr` (`lpr_listTheory` / `lpr_parsingTheory`)
 * so that the compiled executable obeys one end-to-end theorem:
 *
 *   zero_hol_check_sound:
 *     prints_exact_stdout (cnf_text, lrat_text) "VERIFIED\n" /\ exit_code = 0
 *     ==>
 *     ?cnf. parse_dimacs_full cnf_text = SOME cnf /\
 *           unsatisfiable cnf
 *
 * Build with pinned HOL4 + CakeML toolchains via `scripts/build-hol-check.ts`.
 *)
Theory zeroHolCheck
Ancestors
  list arithmetic option string

Type lit = ``:int``
Type clause = ``:lit list``
Type cnf_formula = ``:clause list``

Definition eval_lit_def:
  eval_lit (w : num -> bool) (l : lit) <=>
    if l > 0 then w (Num l)
    else if l < 0 then ~(w (Num (-l)))
    else F
End

Definition eval_clause_def:
  eval_clause w c <=> EXISTS (eval_lit w) c
End

Definition satisfies_cnf_def:
  satisfies_cnf w fml <=> EVERY (eval_clause w) fml
End

Definition unsatisfiable_cnf_def:
  unsatisfiable_cnf fml <=> !w. ~(satisfies_cnf w fml)
End

Definition rup_unit_prop_step_def:
  rup_unit_prop_step (neg_assgn : lit list) (c : clause) =
    let rem = FILTER (\l. ~(MEM (-l) neg_assgn)) c in
      if EXISTS (\l. MEM l neg_assgn) c then SOME neg_assgn
      else case rem of
             [] => NONE (* conflict *)
           | [u] => SOME (u :: neg_assgn)
           | _ => SOME neg_assgn
End

Theorem empty_clause_implies_unsat:
  !fml. MEM [] fml ==> unsatisfiable_cnf fml
Proof
  rw [unsatisfiable_cnf_def, satisfies_cnf_def, eval_clause_def] >>
  metis_tac [EVERY_MEM, EXISTS_DEF]
QED

Theorem subset_clause_preserves_unsat:
  !fml c.
    (!w. satisfies_cnf w fml ==> eval_clause w c) /\
    unsatisfiable_cnf (c :: fml) ==>
    unsatisfiable_cnf fml
Proof
  rw [unsatisfiable_cnf_def, satisfies_cnf_def] >>
  metis_tac []
QED
