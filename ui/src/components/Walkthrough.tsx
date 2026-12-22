import { useEffect, useRef } from "react";
import { displayPrompt, type WalkthroughStep } from "../walkthrough";
import "../walkthrough.css";

interface Props {
  steps: WalkthroughStep[];
  activeIndex: number;
  sessionPrompt: string;
  live: boolean;
  status: string;
  onStep: (index: number) => void;
}

export function Walkthrough({ steps, activeIndex, sessionPrompt, live, status, onStep }: Props) {
  const scrollArea = useRef<HTMLElement>(null);
  const card = useRef<HTMLElement>(null);
  const outline = useRef<HTMLOListElement>(null);
  const activeRow = useRef<HTMLLIElement>(null);
  const step = steps[activeIndex];

  useEffect(() => {
    const list = outline.current;
    const row = activeRow.current;
    if (!list || !row) return;
    const bottom = row.offsetTop + row.offsetHeight;
    if (row.offsetTop < list.scrollTop) list.scrollTop = row.offsetTop;
    if (bottom > list.scrollTop + list.clientHeight) list.scrollTop = bottom - list.clientHeight;
  }, [activeIndex, steps.length]);

  function go(index: number) {
    onStep(index);
    const viewport = scrollArea.current?.getBoundingClientRect();
    if (viewport && card.current && card.current.getBoundingClientRect().top < viewport.top) {
      card.current.scrollIntoView({ block: "start" });
    }
  }

  const prompt = displayPrompt(step?.prompt || sessionPrompt);
  return (
    <section className="walkthrough" ref={scrollArea}>
      <div className="walkthrough-inner">
        {prompt && (
          <section className="guide-task" aria-labelledby="guide-task-title">
            <h1 id="guide-task-title">{step?.source} · 用户任务 <span>{status}</span></h1>
            <p>{prompt}</p>
          </section>
        )}
        {step ? (
          <div className="guide-layout">
            <section className="guide-card" aria-labelledby="guide-step-title" ref={card}>
              <div className="guide-card-top">
                <div className="guide-step-meta">
                  <span className="guide-step-count">{step.source} · 第 {activeIndex + 1} 步 / 共 {steps.length} 步</span>
                  <span className={`guide-status ${step.tone}`}>{step.status}</span>
                </div>
                <h2 id="guide-step-title" aria-live={live ? "off" : "polite"}>{step.title}</h2>
                {step.target && (
                  <div className="guide-target">
                    <span>操作对象</span>
                    <code>{step.target}</code>
                  </div>
                )}
              </div>
              <dl className="guide-explanation">
                <div>
                  <dt>这一步有什么用</dt>
                  <dd>{step.purpose}</dd>
                </div>
                <div className={`guide-check ${step.tone}`}>
                  <dt>{step.verdict || "安全守护的判断"}</dt>
                  <dd>{step.check}</dd>
                  {step.suggestion && <dd><b>建议</b>　{step.suggestion}</dd>}
                </div>
                <div>
                  <dt>实际结果</dt>
                  <dd>{step.result}</dd>
                </div>
              </dl>
              <nav className="guide-nav" aria-label="逐步查看">
                <button type="button" disabled={activeIndex === 0} onClick={() => go(activeIndex - 1)}>
                  <span aria-hidden="true">←</span> 上一步
                </button>
                <progress aria-label="讲解进度" value={activeIndex + 1} max={steps.length} />
                <button
                  className="guide-next"
                  type="button"
                  disabled={activeIndex === steps.length - 1}
                  onClick={() => go(activeIndex + 1)}
                >
                  下一步 <span aria-hidden="true">→</span>
                </button>
              </nav>
            </section>
            <nav className="guide-outline" aria-labelledby="guide-outline-title">
              <h2 id="guide-outline-title">动作顺序</h2>
              <ol className="guide-list" role="list" ref={outline}>
                {steps.map((entry, index) => (
                  <li key={entry.eventIndex} ref={index === activeIndex ? activeRow : undefined}>
                    <button
                      type="button"
                      aria-current={index === activeIndex ? "step" : undefined}
                      onClick={() => go(index)}
                    >
                      <span className="guide-list-index" aria-hidden="true">{index + 1}</span>
                      <span className="guide-list-text">
                        <span>{entry.title}</span>
                        {(entry.tone === "attention" || entry.tone === "blocked") && (
                          <small className={entry.tone}>{entry.status}</small>
                        )}
                      </span>
                    </button>
                  </li>
                ))}
              </ol>
            </nav>
          </div>
        ) : (
          <section className="guide-card guide-empty">有操作记录后，会在这里逐步显示。</section>
        )}
      </div>
    </section>
  );
}
