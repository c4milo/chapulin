// The calls each driver of test/binsec makes (docs/decisions.md 350).
#ifndef CH_BINSEC_DRIVER_H
#define CH_BINSEC_DRIVER_H

// The address where each run of checkct halts. It loops, so a run that
// misses it reaches no instruction past the operation.
void done(void);

#endif
