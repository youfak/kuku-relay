const WINDOW_MS = 5_000;

// 只计交给对端发送队列的 KRP 字节。状态仅供观测，不重试不确定的 RPC，
// 避免重复计数；异常重启或上报失败时可能少计，不用作计费或授权依据。
export class RoomTraffic {
  constructor(ctx, directory) {
    this.ctx = ctx;
    this.directory = directory;
  }

  up = 0;
  down = 0;
  next = 0;
  busy = false;

  add(role, bytes) {
    if (!bytes) return;
    if (role === 'host') this.up += bytes;
    else this.down += bytes;
    if (!this.busy) this.#schedule();
  }

  #schedule() {
    // 首帧立即上报；有新数据才安排一次尾批，空闲时不循环唤醒房间。
    this.busy = true;
    const delay = this.next - Date.now();
    if (delay > 0) setTimeout(() => this.#flush(), delay);
    else this.#flush();
  }

  #flush() {
    const delta = { up: this.up, down: this.down };
    this.up = this.down = 0;
    this.next = Date.now() + WINDOW_MS;
    this.ctx.waitUntil(this.#report(delta));
  }

  async #report(delta) {
    try {
      await this.directory.getByName('/admin').recordTraffic(delta);
    } catch {
      // 管理面故障不能关闭中继，且每个房间最多保留一个待完成的 RPC。
    } finally {
      this.busy = false;
      if (this.up || this.down) this.#schedule();
    }
  }
}
