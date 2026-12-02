/// <reference types="vite/client" />

interface ImportMetaEnv {
  /** 只在 `npm run build:demo` 里是 '1'：演示产物带模拟桥接。 */
  readonly VITE_XIANSI_DEMO?: string;
}
