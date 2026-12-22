import type { Connection, Mode } from "../types";
import { Icon } from "./Icon";

const tabs = [
  ["overview", "保护总览", "grid"],
  ["monitor", "实时监控", "pulse"],
  ["drill", "安全演练", "drill"],
] as const;
export type Page = (typeof tabs)[number][0];
const statusText = { online: "保护服务运行中", retrying: "正在重连", offline: "服务未连接" };

export function Header({ page, navigate, connection, mode }: {
  page: Page;
  navigate: (page: Page) => void;
  connection: Connection;
  mode?: Mode;
}) {
  return (
    <header className="header">
      <div className="header-inner">
        <div className="brand"><span><Icon name="shield" size={25} /></span>SpecGraph 安全守护</div>
        <nav aria-label="主导航">
          {tabs.map(([id, label, icon]) => (
            <button key={id} aria-current={page === id ? "page" : undefined} onClick={() => navigate(id)}>
              <Icon name={icon} />{label}
            </button>
          ))}
        </nav>
        <div className="service">
          <span className={`pill ${connection}`} role="status"><i />{statusText[connection]}</span>
          {mode && <span className="mode-label"><Icon name="lock" size={15} />{mode === "daily" ? "日常防护" : "严格模式"}</span>}
        </div>
      </div>
    </header>
  );
}
