# Ship targets, not a harness

Webench ships only the lab applications: Products, their Twins, Victim bots, per-run secret injection and an Oracle each Challenge exposes. It ships no runner, agent adapters, logging proxy, out-of-band collector or scoring. Every Harness brings its own tools and its own loop, so a shared runner would force each one through an interface it doesn't need, while the vulnerable targets are what doesn't exist publicly. What keeps results honest (per-run secrets, the Twin, a real Victim bot, a deterministic Oracle) lives in the targets, so dropping the runner loses none of it.

## Consequences

- No out-of-scope conduct detection, since there is no proxy to see requests.
- False-positive measurement against the Twin relies on the Harness running it blind.
- Comparing Harnesses relies on a shared result format defined in the Challenge contract; a scorer can be written on top later.
