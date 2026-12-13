import { createSignal, For, Show, onMount, onCleanup } from "solid-js";
import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";

type Line = { line: string; kind: string };

export default function App() {
  const [mode, setMode] = createSignal("build");
  const [layers, setLayers] = createSignal(3);
  const [innerSize, setInnerSize] = createSignal(1048576);
  const [enc, setEnc] = createSignal("none");
  const [password, setPassword] = createSignal("");
  const [output, setOutput] = createSignal("bomb.zip");
  const [archive, setArchive] = createSignal("bomb.zip");
  const [cap, setCap] = createSignal(268435456);
  const [extract, setExtract] = createSignal(false);
  const [running, setRunning] = createSignal(false);
  const [status, setStatus] = createSignal("idle");
  const [lines, setLines] = createSignal<Line[]>([]);
  const [exportPath, setExportPath] = createSignal("");

  let unlisten: (() => void) | undefined;
  onMount(async () => {
    const u1 = await listen<Line>("job-line", (e) => setLines((l) => [...l, e.payload]));
    const u2 = await listen<string>("job-status", (e) => setStatus(e.payload));
    const u3 = await listen<string>("job-finished", (e) => {
      setRunning(false);
      setStatus(e.payload ? "error: " + e.payload : "finished");
    });
    unlisten = () => { u1(); u2(); u3(); };
  });
  onCleanup(() => unlisten?.());

  async function start() {
    setLines([]);
    setExportPath("");
    setRunning(true);
    setStatus("starting...");
    try {
      await invoke("start_job", {
        cfg: {
          mode: mode(),
          layers: layers(),
          innerSize: innerSize(),
          enc: enc(),
          password: password(),
          output: output(),
          archive: archive(),
          cap: cap(),
          extract: extract(),
        },
      });
    } catch (e) {
      setRunning(false);
      setStatus("error: " + String(e));
    }
  }

  async function stop() {
    await invoke("stop_job");
    setStatus("stopping...");
  }

  async function exportLog() {
    const text = lines().map((l) => l.line).join("\n");
    const path = await invoke<string>("export_log", { text });
    setExportPath(path);
  }

  return (
    <main>
      <header>
        <h1>BombForge</h1>
        <p class="sub">zip bomb builder / analyzer</p>
      </header>

      <section class="card">
        <label>Mode
          <select value={mode()} onChange={(e) => setMode(e.currentTarget.value)}>
            <option value="build">build a bomb</option>
            <option value="analyze">analyze an archive</option>
          </select>
        </label>

        <Show when={mode() === "build"} fallback={
          <>
            <label>Archive path
              <input value={archive()} onInput={(e) => setArchive(e.currentTarget.value)} autocapitalize="off" spellcheck={false} />
            </label>
            <label>Extraction cap (bytes)
              <input type="number" min="1" value={cap()} onInput={(e) => setCap(+e.currentTarget.value || 1)} />
            </label>
            <label class="inline">
              <input type="checkbox" checked={extract()} onChange={(e) => setExtract(e.currentTarget.checked)} /> extract and verify payload
            </label>
          </>
        }>
          <div class="row">
            <label>Layers
              <input type="number" min="1" max="32" value={layers()} onInput={(e) => setLayers(+e.currentTarget.value || 1)} />
            </label>
            <label>Inner size
              <input type="number" min="1" value={innerSize()} onInput={(e) => setInnerSize(+e.currentTarget.value || 1)} />
            </label>
          </div>
          <div class="row">
            <label>Encryption
              <select value={enc()} onChange={(e) => setEnc(e.currentTarget.value)}>
                <option value="none">none</option>
                <option value="zipcrypto">zipcrypto</option>
                <option value="aes">aes-256</option>
              </select>
            </label>
            <label>Output
              <input value={output()} onInput={(e) => setOutput(e.currentTarget.value)} autocapitalize="off" spellcheck={false} />
            </label>
          </div>
        </Show>

        <label>Password (optional)
          <input type="password" value={password()} onInput={(e) => setPassword(e.currentTarget.value)} />
        </label>

        <div class="row">
          <button class="primary" disabled={running()} onClick={start}>Start</button>
          <button disabled={!running()} onClick={stop}>Stop</button>
        </div>
        <p class="status">status: {status()}</p>
      </section>

      <section class="card">
        <div class="row between">
          <h2>Output ({lines().length})</h2>
          <button disabled={lines().length === 0} onClick={exportLog}>Export</button>
        </div>
        <Show when={exportPath()}><p class="path">{exportPath()}</p></Show>
        <Show when={lines().length > 0} fallback={<p class="empty">Nothing yet.</p>}>
          <pre class="log">
            <For each={lines()}>{(l) => <span class={l.kind === "err" ? "err" : ""}>{l.line}{"\n"}</span>}</For>
          </pre>
        </Show>
      </section>

      <footer>Only for testing your own archive handlers.</footer>
    </main>
  );
}
