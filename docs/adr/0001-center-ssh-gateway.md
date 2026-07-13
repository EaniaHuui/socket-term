# Center acts as SSH gateway; client never speaks SSH

Some client networks block outbound SSH. The Desktop/Browser client uses only HTTPS/WSS to the Center; the Center opens SSH to Hosts (including localhost when appropriate). Rejected alternatives: pure client-side SSH, and panel-private terminal protocols as the long-term interface.
