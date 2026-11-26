declare module "node:path" {
  const path: {
    sep: string;
    resolve(...paths: string[]): string;
    relative(from: string, to: string): string;
    dirname(p: string): string;
    parse(p: string): { root: string; dir: string; base: string; ext: string; name: string };
    isAbsolute(p: string): boolean;
  };
  export default path;
}

declare module "node:fs" {
  interface StatsLike {
    isSymbolicLink(): boolean;
  }
  const fs: {
    existsSync(p: string): boolean;
    realpathSync(p: string): string;
    lstatSync(p: string): StatsLike;
    readlinkSync(p: string): string;
  };
  export default fs;
}

declare const process: {
  readonly platform: string;
};
