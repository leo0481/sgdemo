import { sourceName, type Block } from "../types";
import { actionTitle, explanation } from "../walkthrough";
import { Icon } from "./Icon";

export function BlockBanner({ block, count, escalation, locate, collapse }: {
  block: Block;
  count: number;
  escalation?: Block;
  locate: (graph: boolean) => void;
  collapse: () => void;
}) {
  const consecutive = block.consecutive ?? escalation?.consecutive ?? 0;
  return (
    <section className="block-banner" role="alert">
      <Icon name="risk" size={32} />
      <div className="block-copy">
        <h2>{block.title_zh || "已拦截风险操作"}<span>本会话已拦截 {count} 次</span></h2>
        {escalation && <strong>{consecutive >= 3
          ? `已连续拒绝 ${consecutive} 次，建议人工介入`
          : `已累计拒绝 ${count} 次，建议人工介入`}</strong>}
        <strong>{sourceName(block.source)} · {actionTitle(block)}</strong>
        <p>{explanation(block) || "这次操作存在风险，已在执行前阻止。"}</p>
        <p><b>建议</b>　{block.suggestion_zh || "请先确认操作目的，再决定是否继续。"}</p>
      </div>
      <div className="block-actions">
        <button onClick={() => locate(false)}><Icon name="locate" size={16} />定位这一步</button>
        <button onClick={() => locate(true)}><Icon name="graph" size={16} />看执行图</button>
        <button onClick={collapse}>收起</button>
      </div>
    </section>
  );
}
