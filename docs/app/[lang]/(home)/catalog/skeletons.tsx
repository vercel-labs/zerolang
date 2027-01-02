import s from "../home.module.css";
import c from "./catalog.module.css";

const ROW_PATTERNS = [
  { id: "36%", summary: "74%", effect: "58%", targets: "82%", size: "56px" },
  { id: "44%", summary: "68%", effect: "72%", targets: "78%", size: "62px" },
  { id: "31%", summary: "82%", effect: "54%", targets: "84%", size: "52px" },
  { id: "48%", summary: "64%", effect: "68%", targets: "76%", size: "60px" },
  { id: "39%", summary: "78%", effect: "60%", targets: "82%", size: "54px" },
  { id: "42%", summary: "70%", effect: "74%", targets: "80%", size: "64px" },
  { id: "34%", summary: "80%", effect: "56%", targets: "84%", size: "52px" },
  { id: "46%", summary: "66%", effect: "66%", targets: "78%", size: "58px" },
  { id: "38%", summary: "76%", effect: "60%", targets: "82%", size: "56px" },
  { id: "41%", summary: "72%", effect: "70%", targets: "76%", size: "60px" },
];

const BYTE_WIDTHS = ["56%", "48%", "64%", "42%", "70%", "52%", "60%", "38%"];

export function CatalogRowsSkeleton({ count = 10 }: { count?: number }) {
  const rows = Array.from(
    { length: count },
    (_, i) => ROW_PATTERNS[i % ROW_PATTERNS.length],
  );
  return (
    <>
      {rows.map((row, idx) => (
        <div
          key={idx}
          className={`${c.row} ${c.skelRow}`}
          aria-hidden="true"
        >
          <div>
            <span
              className={`${c.skeleton} ${c.skelId}`}
              style={{ width: row.id }}
            />
            <span
              className={`${c.skeleton} ${c.skelSummary}`}
              style={{ width: row.summary }}
            />
          </div>
          <span>
            <span
              className={`${c.skeleton} ${c.skelCell}`}
              style={{ width: row.effect }}
            />
          </span>
          <span>
            <span
              className={`${c.skeleton} ${c.skelCell}`}
              style={{ width: row.targets }}
            />
          </span>
          <span>
            <span
              className={`${c.skeleton} ${c.skelCell} ${c.skelRight}`}
              style={{ width: row.size }}
            />
          </span>
        </div>
      ))}
    </>
  );
}

export function CatalogPageSkeleton() {
  return (
    <div
      className={c.page}
      aria-busy="true"
      aria-label="Routine catalog"
    >
      <header className={c.header} aria-hidden="true">
        <div className={c.skelHeaderCopy}>
          <span className={`${c.skeleton} ${c.skelPageTitle}`} />
          <span className={`${c.skeleton} ${c.skelPageSub}`} />
        </div>
        <span className={`${c.skeleton} ${c.skelLink}`} />
      </header>
      <div className={c.toolbar} aria-hidden="true">
        <span className={`${c.skeleton} ${c.skelControl} ${c.skelSearch}`} />
        <span className={`${c.skeleton} ${c.skelControl}`} />
        <span className={`${c.skeleton} ${c.skelControl}`} />
        <span className={`${c.skeleton} ${c.skelControl}`} />
      </div>
      <div className={`${c.row} ${c.labels}`} aria-hidden="true">
        <div>
          <span className={`${c.skeleton} ${c.skelCount}`} />
        </div>
        <span>
          <span className={`${c.skeleton} ${c.skelColLabel}`} />
        </span>
        <span>
          <span className={`${c.skeleton} ${c.skelColLabel}`} />
        </span>
        <span>
          <span
            className={`${c.skeleton} ${c.skelColLabel} ${c.skelRight}`}
          />
        </span>
      </div>
      <div className={c.list}>
        <CatalogRowsSkeleton count={10} />
      </div>
    </div>
  );
}

export function RoutinePageSkeleton() {
  return (
    <article
      className={c.page}
      aria-busy="true"
      aria-label="Routine details"
    >
      <div className={c.crumbs} aria-hidden="true">
        <span className={`${c.skeleton} ${c.skelCrumb}`} />
        <span className={`${c.skeleton} ${c.skelCrumb}`} />
        <span className={`${c.skeleton} ${c.skelCrumbShort}`} />
        <span
          className={`${c.skeleton} ${c.skelCrumb} ${c.skelRight}`}
        />
      </div>
      <span
        className={`${c.skeleton} ${c.skelRoutineName}`}
        aria-hidden="true"
      />
      <div className={c.skelIntent} aria-hidden="true">
        <span className={`${c.skeleton} ${c.skelLine}`} style={{ width: "92%" }} />
        <span className={`${c.skeleton} ${c.skelLine}`} style={{ width: "68%" }} />
      </div>
      <div className={c.bar} aria-hidden="true">
        <span className={`${c.skeleton} ${c.skelPicker}`} />
        <span className={`${c.skeleton} ${c.skelTargetTag}`} />
      </div>
      <div className={c.columns} aria-hidden="true">
        <div>
          <div className={c.contractHead}>
            <span className={`${c.skeleton} ${c.skelHeading}`} />
            <span className={`${c.skeleton} ${c.skelSmallLink}`} />
          </div>
          <dl className={c.facts}>
            {["66%", "48%", "28%", "34%", "52%"].map((w, i) => (
              <div key={i}>
                <dt>
                  <span className={`${c.skeleton} ${c.skelDt}`} />
                </dt>
                <dd>
                  <span
                    className={`${c.skeleton} ${c.skelDd}`}
                    style={{ width: w }}
                  />
                </dd>
              </div>
            ))}
          </dl>
          <span
            className={`${c.skeleton} ${c.skelHeading} ${c.skelSectionGap}`}
          />
          <dl className={c.facts}>
            {["44%", "58%", "90%"].map((w, i) => (
              <div key={i}>
                <dt>
                  <span className={`${c.skeleton} ${c.skelDt}`} />
                </dt>
                <dd>
                  <span
                    className={`${c.skeleton} ${c.skelDd}`}
                    style={{ width: w }}
                  />
                </dd>
              </div>
            ))}
          </dl>
        </div>
        <div className={c.panel}>
          <div className={c.bytes}>
            <div className={c.file}>
              <span className={`${c.skeleton} ${c.skelFileTag}`} />
              <span className={`${c.skeleton} ${c.skelFileTag}`} />
            </div>
            {BYTE_WIDTHS.map((w, i) => (
              <div key={i} className={c.instruction}>
                <span className={`${c.skeleton} ${c.skelOffset}`} />
                <span
                  className={`${c.skeleton} ${c.skelBytes}`}
                  style={{ width: w }}
                />
              </div>
            ))}
          </div>
          <div className={c.skelPanelFoot}>
            <span className={`${c.skeleton} ${c.skelLink}`} />
          </div>
        </div>
      </div>
      <span className={`${c.skeleton} ${c.skelHeading}`} aria-hidden="true" />
      <div className={c.command} aria-hidden="true">
        <span
          className={`${c.skeleton} ${c.skelCmdText}`}
          style={{ width: "62%" }}
        />
        <span className={`${c.skeleton} ${c.skelCmdBtn}`} />
      </div>
      <div className={c.command} aria-hidden="true">
        <span
          className={`${c.skeleton} ${c.skelCmdText}`}
          style={{ width: "74%" }}
        />
        <span className={`${c.skeleton} ${c.skelCmdBtn}`} />
      </div>
    </article>
  );
}

export function CatalogSampleSkeleton() {
  return (
    <section
      className={`${s.wrap} ${s.grid} ${s.catalog}`}
      id="catalog"
      aria-busy="true"
      aria-label="Verified routine catalog"
    >
      <div className={s.catalogCopy} aria-hidden="true">
        <span
          className={`${c.skeleton} ${c.skelHeroLine}`}
          style={{ width: "84%" }}
        />
        <span
          className={`${c.skeleton} ${c.skelHeroLine}`}
          style={{ width: "62%", marginTop: "8px" }}
        />
        <div className={c.skelCopyBlock}>
          <span className={`${c.skeleton} ${c.skelLine}`} style={{ width: "94%" }} />
          <span className={`${c.skeleton} ${c.skelLine}`} style={{ width: "88%" }} />
          <span className={`${c.skeleton} ${c.skelLine}`} style={{ width: "54%" }} />
        </div>
        <div className={c.samples} role="presentation">
          {["58%", "52%", "64%", "70%"].map((w, i) => (
            <div key={i} className={c.skelSampleRow}>
              <span
                className={`${c.skeleton} ${c.skelSampleName}`}
                style={{ width: w }}
              />
              <span className={`${c.skeleton} ${c.skelSampleSize}`} />
            </div>
          ))}
        </div>
        <span
          className={`${c.skeleton} ${c.skelLink}`}
          style={{ marginTop: "24px", width: "196px" }}
        />
      </div>
      <div className={s.catalogPanel} aria-hidden="true">
        <div className={c.sampleTop}>
          <span className={`${c.skeleton} ${c.skelSampleTitle}`} />
          <span className={`${c.skeleton} ${c.skelPicker}`} />
        </div>
        <div className={c.bytes}>
          <div className={c.file}>
            <span className={`${c.skeleton} ${c.skelFileTag}`} />
            <span className={`${c.skeleton} ${c.skelFileTag}`} />
          </div>
          {BYTE_WIDTHS.map((w, i) => (
            <div key={i} className={c.instruction}>
              <span className={`${c.skeleton} ${c.skelOffset}`} />
              <span
                className={`${c.skeleton} ${c.skelBytes}`}
                style={{ width: w }}
              />
            </div>
          ))}
        </div>
        <div className={c.sampleBottom}>
          <span className={`${c.skeleton} ${c.skelSampleMeta}`} />
          <span className={`${c.skeleton} ${c.skelLink}`} />
        </div>
      </div>
    </section>
  );
}
