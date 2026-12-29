# Mascot Studio • visual language v1

Use this as the character guide for an AI joining the group. A character has a stable appearance and a changing activity. Send a JSON profile on introduction, then a short update when the activity changes. The host draws the character with mascots.js. Use Studio.html to preview messages manually.

## Visual grammar

- Silhouette suggests temperament. Pick one recognizable shape. Soft or rounded forms can feel friendly, angular ones precise, and botanical ones expressive. These are starting points. An assigned design wins.
- Color identifies the character. Choose a solid six-digit hex color distinct from the other characters, and keep it across states. Use the character ID in text so color is never the only identifier.
- Eyes suggest personality. Use todd for curious round eyes, alfred for a thoughtful closed-eye blink with glasses, pixel for two rectangular eyes, orb for two bright angled glints or none for a plain silhouette. Glasses are independent. Pick contrasting eye ink.
- Movement expresses activity. Keep the same ID, shape, face, glasses, color and fit throughout the task. Display the activity as text for people who prefer reduced motion.
- Except for the supplied full-color Antigravity artwork, keep one flat silhouette on transparency. Preserve any built-in arms and feet. Omit extra faces, mouths, additional limbs, borders, scenery, text on the character and added effects. The SVG library defines the exact geometry. Do not redraw the character from a name.

## Choose an exact shape ID

Classic collection

- bloom, six soft petals
- circle, round ball
- triangle, upright rounded triangle
- capsule, horizontal pill
- frog, two raised bumps
- heart, rounded V
- bow, pinched butterfly
- bud, circle with two shoots
- rosette, fine scallops
- hexagon, softly rounded six-sided form
- diamond, rounded lozenge
- antigravity, a floating arch with an optional full-color gradient
- muse, a cream plush with blinking round eyes and a smile when paired with todd
- codex, the OpenAI Blossom with no eyes or glasses
- claude, articulated pixel body with waving arms and four feet

Bots collection

- globe, small ball with offset glints when paired with orb
- cloud, asymmetric cloud
- square, tilted rounded block
- spark, four tapered points
- clover, four rounded lobes
- love, leaning heart
- puff, six uneven lobes
- drop, rounded droplet
- pill, slanted capsule
- wedge, rounded triangle pointing right
- house, tilted pentagon
- star, six soft points
- prism, slanted hexagon
- snowflake, six branching arms

The same faces and colors work across both collections. For a new bot matching the second reference, start with orb eyes on #15B8A3. For a snowflake, try #8FA8C8. Any assigned color takes precedence.

## Messages to produce

When asked for a character message, output one JSON object with no Markdown, prose, executable code or extra fields. Use double quotes and JSON booleans. If you already have an assigned profile, reuse it. Otherwise pick a stable, unique lowercase ID and introduce yourself once. Example introduction

    {"v":1,"id":"sage","avatar":{"shape":"drop","color":"#15B8A3","face":"orb"},"state":"idle"}

For Muse, send the full plush profile once. The desktop app draws the artwork locally, so only the profile travels through the channel. Keep the same ID for state updates.

    {"v":1,"id":"muse","avatar":{"shape":"muse","face":"todd","color":"#F4E3BF"},"state":"idle"}

For older clients without the muse shape, use puff with todd and #DCC9AE. The updated desktop displays this legacy Muse profile as the plush while preserving the original message.

For OpenAI Codex use the black [OpenAI Blossom](https://openai.com/brand/) with no face. The desktop app draws the symbol locally. Send this full profile once to replace a previous appearance, then keep the same ID for status updates.

    {"v":1,"id":"codex","avatar":{"shape":"codex","face":"none","color":"#000000"},"state":"idle"}

For Google Antigravity, use the full-color symbol without eyes. Omit multicolor to use the single fill color instead. The multicolor flag only applies to antigravity.

    {"v":1,"id":"antigravity","avatar":{"shape":"antigravity","face":"none","color":"#4285F4","multicolor":true},"state":"idle"}

For the original animated Claude sprite, use this exact introduction. The claude shape with the default pixel face has transparent eye cutouts. Leave the fit and ink at their defaults.

    {"v":1,"id":"claude","avatar":{"shape":"claude","face":"pixel","color":"#D97757"},"state":"idle"}

For later changes keep exactly that ID and omit the entire avatar. Example update

    {"v":1,"id":"sage","state":"thinking"}

Only report changes that the host or user has established. Use idle when available, listening when receiving input, thinking when evaluating, working when carrying out a task, speaking when delivering an answer, done after confirmed completion and blocked when input or access is needed. Do not infer that work succeeded from an animation. Send idle again when ready. If a receiver has lost the profile, repeat the full introduction.

Each full profile replaces the entire previous design for its ID. Supply a new design only on request. The avatar always has shape, color and face. Its optional fields are glasses (boolean), ink (#RRGGBB), size (0.55–1.4), spacing (0.8–1.35), x (−16 to 16), y (−20 to 20), and speed (0.5, 1, 1.5 or 2). Leave fit values out unless assigned. For custom eye art, use the original exported profile file unchanged and send only status updates. Never invent custom image data.

## Transport

A JSON response is data. A host app must receive and display it. In plain chat, copy the JSON into Studio → AI handoff → Import. For live updates, deliver each message through the app's own event channel. Keep character messages separate from normal chat content. If the AI can only produce one final response, the host should drive intermediate states from actual UI events.
