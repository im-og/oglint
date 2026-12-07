# Changelog

## 0.1.6

- Free rewards: an event that gives money or items is now flagged when its only checks are on what the client sent (a type check, a range or a whitelist) or that the player exists. Those checks do not stop someone firing the event in a loop. A cost, a cooldown, a position check or a task state on the server still counts as a real check.
- Clearer message for free rewards.
- Test suite (`npm test`) with vulnerable and safe examples, run on every push.

## 0.1.5

- First public release.
