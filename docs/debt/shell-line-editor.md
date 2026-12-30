# Shell line editor

Shell line editor: lines of 160 characters, all of them ASCII, so a file whose name has any other cannot be typed, nor a password with an accented letter; a line with more or with another is refused whole, and a password that was set with one before that, or with the keypad or the extra key of European keyboards before they sent anything, is the one without it; the keys that only Japanese and Brazilian keyboards have make a line be refused, `/` on the Brazilian one among them, and the `00`, `000` and parentheses of a few keypads are lost with no word; a line typed past the 640 keys kept while a program runs is lost with those after it, which the shell says in its place unless a line before it asks a question or is refused, which drops them too; 32 past lines kept in memory only, lost on restart; a password typed by mistake on a line on a user shows on the screen as it is typed (the log and the history leave it out, and the line is refused); the text of a `set` below `~` is left out of the log and the history too.

- Class: Minor
- Why: It refuses work, or does what the line on the screen says; the password is shown only to the person typing it
- Stage: 2 (the shell rebuilt before the rewrites, and lines in UTF-8)
