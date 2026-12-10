/**
 * 掉电崩溃归档恢复能力统一门面。
 *
 * - `sealCommitment`：带前驱范围承诺的 CHECKPOINT_SEAL 构造与三态核验；
 * - `crashDiagnosis`：崩溃尾部诊断（最后有效封口点 / 中段历史坏块 / Torn Tail / 脏扇区幽灵）；
 * - `recoveryContinue`：字节保留的安全续写、恢复见证、重发幂等裁决与台账对账。
 *
 * 百切点确定性回归见 `src/adversarial/crashCutCampaign.ts` 的 `runCrashCutCampaign`，
 * 终端入口为 `node dist/cli/main.js crash-campaign`。
 */
export * from './sealCommitment';
export * from './crashDiagnosis';
export * from './recoveryContinue';

export { diagnoseCrashTail as diagnoseArchiveCrashTail } from './crashDiagnosis';
export { recoverCrashArchive as recoverCrashArchiveTail } from './recoveryContinue';
export { recoverAndReconcileCrashArchive as recoverAndReconcile } from './recoveryContinue';
