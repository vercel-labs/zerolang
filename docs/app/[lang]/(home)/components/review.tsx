import { FileIcon, Note } from "./annotations";
import s from "../home.module.css";

// A plain-English comparison, not a historical patch. The added rule is
// examples/pingpong/intent.md § Timeout semantics, checked by check_timeout.
const lines = [
  [26, 26, "", "## Timeout semantics"],
  [27, 27, "", ""],
  [28, null, "−", "A connection expires after 3 seconds without data."],
  [null, 28, "+", "A connection expires 3 seconds after it opens."],
  [null, 29, "+", "Incoming data never resets the deadline."],
] as const;

const questions = [
  {
    line: 28,
    question: "How does the code match the intent?",
    reviewer: "Your agent",
    answer:
      "The server sets the deadline when the connection opens. The proof shows that the timeout check never flags an active connection too early.",
  },
  {
    line: 29,
    question: "What could still go wrong?",
    reviewer: "Second agent",
    answer:
      "The proof doesn’t cover the server’s main loop. I’d send a byte every second and check when the server actually closes the connection.",
  },
];

export function Review() {
  return (
    <section id="review" className={`${s.wrap} ${s.grid} ${s.review}`}>
      <div className={s.reviewHead}>
        <h2>
          Review the intent diff, <br />
          not the machine code.
        </h2>
        <p>
          Start with what changed in <code>intent.md</code>. Ask your agent how
          the code and proofs match it. Bring in a second agent to look for
          risks.
        </p>
      </div>
      <figure className={s.patch}>
        <figcaption className={s.filename}>
          <FileIcon />
          <code>
            pingpong/<b>intent.md</b>
          </code>
          <span>Example</span>
          <span className={s.added}>+2</span>
          <span className={s.removed}>−1</span>
        </figcaption>
        <div className={s.hunk} aria-hidden="true">
          @@ -26,3 +26,4 @@
        </div>
        {lines.map(([before, after, sign, text]) => (
          <div key={`${before}:${after}`} className={s.line} data-change={sign}>
            <span aria-hidden="true">{before}</span>
            <span aria-hidden="true">{after}</span>
            <b aria-hidden="true">{sign}</b>
            <code>
              {sign && (
                <span className="sr-only">
                  {sign === "+" ? "Added: " : "Removed: "}
                </span>
              )}
              {text}
            </code>
          </div>
        ))}
      </figure>
      <div className={s.discussion}>
        {questions.map(({ line, question, reviewer, answer }) => (
          <div key={line} className={s.thread}>
            <h3>
              <svg
                width="16"
                height="16"
                aria-hidden="true"
                viewBox="0 0 16 16"
                fill="none"
                stroke="currentColor"
                strokeWidth="1.35"
                strokeLinejoin="round"
              >
                <path d="M2 2h12v9H7l-4 3v-3H2z" />
              </svg>
              {question}
              <small>Line {line}</small>
            </h3>
            <div className={s.answer}>
              <b>{reviewer}</b>
              <p>{answer}</p>
            </div>
          </div>
        ))}
      </div>
      <div className={s.behavior}>
        <h3>Example: a slow client</h3>
        <div className={s.timeline} aria-hidden="true">
          {["Open", "1 byte", "1 byte", "Expiry"].map((event, second) => (
            <div key={second}>
              <span>{event}</span>
              <i />
              <span>{second} s</span>
              {second === 2 && <Note name="reset" />}
            </div>
          ))}
        </div>
        <p>
          A byte arrives at 1 second and another at 2 seconds. Neither changes
          the 3-second deadline.
        </p>
        <a
          className={s.textLink}
          href="https://github.com/vercel-labs/zerolang/tree/main/examples/pingpong"
        >
          Inspect pingpong ↗
        </a>
      </div>
    </section>
  );
}
