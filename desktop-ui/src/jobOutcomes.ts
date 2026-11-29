import type { StudioJob } from "./api";

/** A finished evaluation is successful only when its saved acceptance passed. */
export function completedSuccessfully(job: StudioJob): boolean {
  return job.status === "completed" && (job.kind === "generation"
    || job.scorecard?.acceptance_passed === true && !job.scorecard.error);
}

/**
 * A job that is over for good: finished, or stopped with no checkpoint to resume. Mirrors the
 * service's `job_cannot_continue`; queued, running, paused and resumable jobs can still continue.
 */
export function cannotContinue(job: StudioJob): boolean {
  return ["completed", "failed", "cancelled"].includes(job.status) || (job.status === "stopped" && !job.can_resume);
}

/** A failed engine can still be alive while it closes files. */
export function generationFailureCleanup(job: StudioJob): boolean {
  return job.kind === "generation" && job.status === "running" && job.progress?.phase === "Failure Cleanup";
}

/** Show failed outcomes while retaining the underlying job lifecycle. */
export function jobDisplayStatus(job: StudioJob): string {
  if (generationFailureCleanup(job)) return "failed";
  return job.status === "completed" && job.kind === "evaluation"
    && (job.scorecard?.error || job.scorecard?.acceptance_passed === false)
    ? "failed" : job.status;
}
