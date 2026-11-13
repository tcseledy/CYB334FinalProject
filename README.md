# CYB334FinalProject
Miami University CYB 334 Fall 2026 Final Project: Design and implementation of a network security tool using an isolated lab environment. Features network traffic generation, intrusion detection, automated response, and security analysis using Python, Scapy, Snort3, and Mininet. Contributors are Theo Cseledy, Keaton Travis, Alex Lacheta, and Colin O'Rourke. 

For our Project we chose Track A — Agentic Network Pen-Testing (AI-driven).

> ## Structure (so far at least)
>
> I've split up our original "agent.py" pipeline into 4 parts: main, luna, attacker, and defender.
> Luna is the wrapper for our LLM calls and is the only one which directly touches OpenRouter.
>
> Attacker and Defender host our offensive and defensive agents (and their tools) respectively. They're both adapted from Keaton's original attacker agent code.
>
> Rather than writing their own linux scripts, they call from a pre-provided menu that gets read by parseCommand. If the command is correct and warrants action, it'll return a self call to that function with the appropriate arguments. If an error occurs or not extraneous action is required, None (i.e. null) will be returned.
>
> Main will eventually host the full loop of our Mininet network and the two opposing agents.

> ## How to update the agents
>
> In order to add new tools, you'll have to add it (and an explanation) using the same format listed in its main prompt under that agent's executeLoop function. After adding it to the agent's "menu", you'll obviously need to add a function for the attack itself and update that agent's parseCommand function accordingly. It should be relatively easy to just add a new case to the existing match-cases there.
>

> ## Updates/revisions required
>
> Most of my code is just a rework of Keaton's to make it easier to call and build off of, so we'll need to make a few changes to actually get stuff done.
>
> ### Actually write main.py
>> Right now, main is 99% just a fork of what Keaton had and I'm fairly certain it doesn't play well with the changes I made. We'll need to rewrite most of it to get the network up and use the threading library to allow the agents to run simultaneously. Also it'd be great if we slapped on a time.sleep thing so they don't obliterate our token store.
>
> ### Persistent findings (to an extent)
>> As it stands, my current infrastructure doesn't let the agents "remember" anything so it's a little circular. It'd be great if we could figure out a way for our defender to reference previous tcpdump scans or at least their statistics in brief. Additionally, the attacker can only run reconaissance but can't remember any of its findings, which is detrimental for obvious reasons.
>>
>> Checking for None responses from parseCommand to run a default behavior (tcpdump/nmap) is probably the base case I'd go with.
>
> ### Expanded attacker tools
>> Right now, the attacker can only poke around for vulnerable ports. Ideally, it'd be great if we gave it access to other IPs on the network as well as some proper attacks like a SYN-FLOOD or DOS with optional IP spoofing.
>> I'd do this after figuring out persistence since until that point the attacker is just firing stuff off blindly.
>
> ### Logging
>> Self explanatory, there's already some infrastructure Keaton and I have built in to make logging actions taken, errors occured, and tokens used easier. It'd be great if someone could formally get it up and running and outputting somewhere.
>
> That's everything I can think of rn but obviously if prof asked for something more we oughta do that too.