---
ticket: ticket-e682-2026-12-29-the-agent-tools-of-the-factory
title: The Agent Tools of the Factory
state: proposed
created_at: 2026-12-29T18:16:38Z
proposed_by: The factory
---

## Note

The factory has agent tools of its own now: `factory-ws` (an agent in its own jj workspace and jail) and `factory-lab` (a
NixOS VM for agents). A project takes them from the input `factory` of its `flake.nix`, and gets new ones with each `nix
flake update factory`. The factory wrote this ticket once for this project, because its `flake.nix` has no such input.

What changes:

1. `flake.nix` gets the input, without `follows`, so the tools are the same store paths as those of the factory:

   ```nix
   factory.url = "git+file:///home/one/projects/factory?ref=HEAD";
   ```

2. The devshell gets the two tools, before the commands of the system on the `PATH`:

   ```nix
   inputs.factory.packages.${system}.factory-ws
   inputs.factory.packages.${system}.factory-lab
   ```

3. A folder `agent-tools/` goes, with its import in `flake.nix` and the inputs that only it used, often `jail-nix`,
   `llm-agents`, `pi` and `microvm`.
4. `AGENTS.md` and the other rules for agents name `factory-ws` instead of `agent-ws`, and `factory-lab` instead of
   `lab`. The commands stay the same, except `agent-ws land <name>`: that is `factory ship <name>` now.

The jail of the agent does not show the folder of the factory, so it can not lock the new input: leave `flake.lock` as it
is. The last message tells the owner to run `nix flake lock` in the project after Ship.

## Plan

## Talk
