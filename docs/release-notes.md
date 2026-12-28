## Windows

1. Download `loglens-windows-x64.zip` and extract it.
2. Run `loglens.exe` and keep its window open.
3. Open http://127.0.0.1:8787 in your browser.

The program isn't code-signed, so Windows may show a "Windows protected your PC" warning the first time. Choose **More info**, then **Run anyway**.

## Linux

For 64-bit Intel or AMD systems with glibc 2.35 or later, such as Ubuntu 22.04. It needs the `libwayland-client0` package.

```bash
tar -xzf loglens-linux-x64.tar.gz
./loglens/loglens
```

Then open http://127.0.0.1:8787. Saving threat intel API keys and opening `.evtx` files work only on Windows.

## Included

**If you share a folder with other people, update everyone together.** An older version still opens the same cases, but saving one with it drops the newer details, such as saved lookups, reviewed findings, exclusions and the duplicates you chose to keep. Its changes are also missing from Audit.

New in 0.9.3:

- **Logs:** the × stays on the corner of the orange border when you move or hide the Time column.

New in 0.9.2:

- **Logs:** the × that removes the orange border is now a round button on the corner of the border.

New in 0.9.1:

- **Where it came from:** when you change text that came from elsewhere, only what you changed is marked **Investigator**, down to a single letter. When you replace most of a line, all of it is yours. The line numbers are gone.
- **Logs:** an event you open from a link has an orange border instead of an orange background. Click the **×** in that row to remove it.
- **Graph:** a linked case always shows its name instead of its ID.

New in 0.9.0:

- **Findings:** a new tab checks every log in the case with rules, and lists what is worth a look, the worst first. Keep what matters, dismiss what is normal, exclude addresses you trust, and pin events to the timeline. It also says how well each file could be checked.
- **Trace back:** start from a bad IP address, account, link or file, and see the likely start of the attack, each step after it, and the other accounts it reached. You can also start it from an event or an indicator.
- **Where it came from:** what was added from another tab has a small mark. Click it to go back to the finding, trace, log event, graph or note. What someone typed is marked **Investigator**. Each kind of source has its own color, also on the lines in a text box.
- **Log guide:** what you or a coworker asked for is marked **Investigator requested**, with the date. **LogLens suggests** marks the logs nobody has requested yet.
- **Detection rules:** a page under **Workspace** shows every rule with its exact text. Turn rules on or off, add Sigma rules, or write your own with the guide or your AI assistant.
- **Audit:** a window you can open from any case tab lists what changed in a case, when, and on which computer. Go to a change, undo it, or redo it. Changes to logs and evidence files can't be undone. It starts with changes made in this version.
- **Graph:** **How it spread** shows how the attacker probably got in and which accounts were affected. It replaces the timeline lanes and the co-occurrence matrix. The lines in the entity network are easier to see.
- **Linked cases:** unlink a case that shares an indicator but doesn't belong. It stays out of the **Overview**, **IOCs** and **Graph** tabs until you link it again, and nothing in it is changed.
- **Timeline:** arrows on the line show which way time runs, also with the newest first.
- **Logs:** the MITRE ATT&CK section of an event is closed until you open it, and names the techniques that the detection rules match. A link to an event shows it in orange among similar events around that time.
- **Speed:** the **Timeline** opens without a freeze in large cases, and the Aurora background uses less of the computer.
- **Personalization:** a page under **Workspace** for the theme, page width, background and guided tour. It can also put the case tabs in a menu that slides out from the left.
- **Report:** the sections use the full width, with an index that shows what is reviewed or has changed. The eye button turns on the live preview.
- **Notes:** a larger window lists your notes along a line, with search, headings, lists and quotes.
- **Less text, easier to read:** explanations moved behind a **?** button, text is larger with more contrast, and what matters stands out. Severity and status now show beside the case title on every tab.
- **Okta logs:** the account is now recognized. Import the file again to see it on the Logs tab.

New in 0.8.1:

- **Case handoff:** a finished case stays reviewed and finalized when you import it. If you imported one before this version, import its `.zip` again, or review its evidence and finalize it once more.

New in 0.8.0:

- **Guided tour:** choose **Workspace → Personalization → Start the tour** to be walked through every tab with a made-up case. Each step highlights a part of the screen and says what it is for. You can click and type as you go. It runs apart from your own cases, and ending it takes you back to where you were.

New in 0.7.1:

- **Logs to pull next** no longer slows down the **IOCs** tab in large cases, and the graph checks the logs again each time you open it.
- **Fewer wrong suggestions:** Google's "User log events" export is recognized by its file name, and "alex" and "alex@example.org" count as one person when only one address fits.
- **Graph:** the side panel shows as soon as the graph opens.
- **AI import:** a time zone that the assistant gives as "local", "unknown" or "not stated" now uses the zone you choose in the review.

New in 0.7.0:

- **AI import:** a button on the **Overview** tab gives you a prompt for the AI assistant you already use. Paste its answer back, and LogLens fills in case details, the write-up, timeline events, indicators and tasks. You approve each item first. Notes from chats, tickets or emails are optional, because the assistant can work from the case alone. LogLens sends nothing itself.
- **One place for AI drafts:** AI import replaces the **AI** mode of the write-up. It can add what is missing or write the write-up again. Cases that used that mode open as **Assisted**, with their text unchanged.
- **Possible duplicates:** when two entries look alike, LogLens shows them side by side so you can merge them, delete one or keep both. It never removes anything by itself.
- **Logs to pull next:** when you find a new account or IP address, LogLens suggests which logs to request if the case doesn't have them. The suggestions show in the **Log guide**, on the **IOCs** tab and in the graph.

New in 0.6.0:

- **Import logs from more tools:** Microsoft Entra ID, Microsoft Defender advanced hunting, Cisco Duo, AWS CloudTrail, Proofpoint TAP and Check Point Harmony email events. Excel files and `name=value` firewall logs can be read too. The [log formats page](https://github.com/void4121/LogLens/blob/main/docs/log-formats.md) says which exports are not confirmed yet.
- **Match the columns of a file:** choose which column holds the time, user, event, IP address and detail, on the **Logs** tab under **Data**. You can undo it.
- **Log guide:** a button on the **Logs** tab lists what to request from each tool, for whom and for which dates, and keeps track of what has arrived.
- **Source addresses:** when a firewall log has both the real and the translated source address, events show the real one. Import earlier files again, or match their columns, to correct them.
- **Report:** the **Report** tab opens straight to the report editor.

New in 0.5.0:

- **Faster:** the graph opens right away instead of waiting for the logs of every other case. The moving background is smoother, most of all in Firefox.
- **Map:** IP locations show on a built-in map with country borders and, for nine large countries, states or provinces. It needs no key and no internet connection. Addresses known only by country are hollow, so they aren't mistaken for exact places.
- **Lookups are saved:** threat intelligence results stay with the case, with the time of the lookup. Choose **Look up again** to refresh one.
- **Indicators:** a panel beside the list sums up every indicator in the case, and checked results copy as clean text. The Word report includes the notes you write on them.
- **Timeline:** times can be shown in Eastern time. Entries show their details and "Why is this meaningful?" without opening them.
- **Write-up:** **Fill in from case details** drafts the response write-up, which you can then edit. Each incident type has its own recommendations.
- **Playbooks** open as a readable page, and you edit them row by row. A team can keep them in a shared folder.
- **Plain text logs** can be imported.
