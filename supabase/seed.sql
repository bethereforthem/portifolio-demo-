-- =============================================================================
-- ThinkBig Lin Cyber – starter data
-- Run AFTER the three files in migrations/ (SQL Editor → New query → Run).
-- Safe to run more than once: rows that already exist are skipped, and
-- anything an admin has edited is kept.
-- =============================================================================

-- -----------------------------------------------------------------------------
-- Website settings (edited later in the admin panel)
-- -----------------------------------------------------------------------------
insert into public.site_settings (key, value) values
  ('company', '{"name": "ThinkBig Lin Cyber", "tagline": "Learn cybersecurity, get expert help, and protect your business.", "founder": "David Kayigamba", "founder_title": "Founder & CEO", "founder_quote": "We founded this company on one belief: security should never be a luxury."}'),
  ('contact', '{"email": "hello@thinkbiglincyber.com", "phone": "+250 781 042 421", "address": "Innovation Tower, Kigali, Rwanda", "hours": "Monday – Friday, 8:00 – 18:00 (SOC 24/7)"}'),
  ('hero_words', '["24/7 Threat Monitoring", "Penetration Testing", "Cybersecurity Courses", "Expert Support", "Security Awareness Training"]'),
  ('stats', '[{"value": 500, "suffix": "+", "label": "Clients Protected"}, {"value": 12, "suffix": "M+", "label": "Threats Blocked Daily"}, {"value": 99, "suffix": ".9%", "label": "Uptime SLA"}, {"value": 24, "suffix": "/7", "label": "SOC Coverage"}]'),
  ('why_points', '[{"title": "Real-time intelligence", "text": "global threat feeds enrich every alert we send you."}, {"title": "Certified experts", "text": "OSCP, CISSP and CISM engineers on every account."}, {"title": "Learn while you are protected", "text": "short courses and articles for your whole team."}, {"title": "Online dashboard", "text": "manage services, reports, courses and support cases from one portal."}, {"title": "Transparent pricing", "text": "pay per service — cancel or upgrade anytime."}]'),
  ('response_time', '"< 8 minutes"')
on conflict (key) do nothing;

-- -----------------------------------------------------------------------------
-- Services
-- -----------------------------------------------------------------------------
insert into public.services (slug, name, description, image_url, sort_order, features) values
  ('soc', '24/7 Threat Monitoring (SOC)', 'Our SOC watches your network every second of every day, detecting and stopping threats before they reach you.',
   'https://images.unsplash.com/photo-1558494949-ef010cbdcc31?auto=format&fit=crop&w=900&q=80', 1,
   array['Round-the-clock analysts', 'SIEM and log monitoring', 'Monthly threat report']),
  ('pentest', 'Penetration Testing', 'Certified ethical hackers test your systems the way real attackers would — so you can fix weaknesses first.',
   'https://images.unsplash.com/photo-1550751827-4bd374c3f58b?auto=format&fit=crop&w=900&q=80', 2,
   array['Web, mobile and network tests', 'Clear risk ratings', 'Free re-test after fixes']),
  ('cloud', 'Cloud Security', 'Hardened configurations, identity governance and continuous compliance for AWS, Azure and GCP workloads.',
   'https://images.unsplash.com/photo-1451187580459-43490279c0fa?auto=format&fit=crop&w=900&q=80', 3,
   array['Configuration review', 'Identity and access audit', 'Continuous compliance checks']),
  ('network', 'Network Defense', 'Firewalls, segmentation and intrusion prevention engineered by experts and tuned to your traffic.',
   'https://images.unsplash.com/photo-1518770660439-4636190af475?auto=format&fit=crop&w=900&q=80', 4,
   array['Firewall design', 'Network segmentation', 'Intrusion prevention']),
  ('data', 'Data Protection & Compliance', 'Encryption, data loss prevention and audit-ready compliance for GDPR, PCI-DSS and ISO 27001.',
   'https://images.unsplash.com/photo-1563986768609-322da13575f3?auto=format&fit=crop&w=900&q=80', 5,
   array['Data classification', 'Encryption at rest and in transit', 'Audit preparation']),
  ('training', 'Security Awareness Training', 'Phishing simulations and hands-on training that turn your team into a human firewall.',
   'https://images.unsplash.com/photo-1526374965328-7f61d4dc18c5?auto=format&fit=crop&w=900&q=80', 6,
   array['Phishing simulations', 'Short online courses', 'Progress reports for managers']),
  ('all', 'Full Suite — All Services', 'Every ThinkBig Lin Cyber service in one plan, with a dedicated security advisor.',
   'https://images.unsplash.com/photo-1544197150-b99a580bb7a8?auto=format&fit=crop&w=900&q=80', 7,
   array['All services included', 'Dedicated advisor', 'Priority response'])
on conflict (slug) do update set
  image_url  = coalesce(public.services.image_url, excluded.image_url),
  sort_order = case when public.services.sort_order = 100 then excluded.sort_order else public.services.sort_order end,
  features   = case when public.services.features = '{}' then excluded.features else public.services.features end;

-- -----------------------------------------------------------------------------
-- Learning articles
-- -----------------------------------------------------------------------------
insert into public.learning_articles (title, topic, level, body, is_published)
select v.title, v.topic, v.level, v.body, true from (values
  ('What is cybersecurity?', 'Basics', 'beginner',
   E'Cybersecurity is the protection of computers, phones, networks and data from attacks, damage and unauthorized access.\n\nIt keeps three things safe, known as the CIA triad: confidentiality (only the right people can see data), integrity (data is not changed by attackers) and availability (systems work when you need them).\n\nEveryone has a role: companies protect their systems, and each person protects their own accounts and devices.'),
  ('How to spot a phishing message', 'Phishing', 'beginner',
   E'Phishing messages pretend to come from a trusted bank, company or friend.\n\nWarning signs: urgent language, a link that does not match the real website, requests for passwords or codes, unexpected attachments and spelling mistakes.\n\nNever type your password after clicking a link in a message — open the official website or app yourself.'),
  ('Strong passwords and multi-factor authentication', 'Accounts', 'beginner',
   E'Use a long password (12 characters or more) that you do not use anywhere else, and keep it in a password manager.\n\nThen turn on multi-factor authentication (MFA): even if someone steals your password, they still need the code from your phone.\n\nAuthenticator apps are safer than SMS codes, because SMS messages can be redirected.'),
  ('Mobile money and SIM-swap fraud', 'Fraud', 'beginner',
   E'In a SIM-swap attack, criminals convince a mobile operator to move your number to their SIM card. Then they receive your codes and can empty your mobile money account.\n\nProtect yourself: set a PIN with your operator, never share one-time codes, and act fast if your phone suddenly loses network — call your operator from another phone.'),
  ('Keeping your phone safe', 'Devices', 'beginner',
   E'Install apps only from the official store, keep the system updated and lock the screen with a PIN or fingerprint.\n\nReview app permissions: a torch app does not need your contacts or messages.\n\nTurn on remote locate and wipe, so a lost phone does not become a data leak.'),
  ('Securing your home Wi-Fi', 'Networks', 'beginner',
   E'Change the router''s default admin password, use WPA2 or WPA3 encryption and choose a long Wi-Fi password.\n\nUpdate the router firmware and turn off WPS and remote management if you do not need them.\n\nCreate a separate guest network for visitors and smart devices.'),
  ('What to do if your account is hacked', 'Incident response', 'beginner',
   E'1. Change the password from a safe device and sign out of all sessions.\n\n2. Turn on MFA and check the recovery email and phone number.\n\n3. Tell your contacts not to trust strange messages sent from your account.\n\n4. Check bank and mobile money activity. If you need help, report the issue on our Support page.'),
  ('Ransomware explained', 'Malware', 'intermediate',
   E'Ransomware encrypts files and asks for payment to unlock them. It usually enters through phishing emails, unpatched systems or weak remote access.\n\nThe best defence is good backups that are kept offline, fast patching and MFA on remote access.\n\nPaying does not guarantee you get your data back, and it funds criminals.'),
  ('Social engineering tricks', 'Phishing', 'intermediate',
   E'Social engineering attacks people instead of computers: fake IT support calls, urgent requests from a "boss", or a stranger following staff through a door.\n\nAttackers use urgency, authority and fear. Slow down, verify requests through a second channel and follow company procedures.'),
  ('Backups: the 3-2-1 rule', 'Data protection', 'intermediate',
   E'Keep 3 copies of important data, on 2 different types of storage, with 1 copy off-site or offline.\n\nTest restoring your backups regularly — a backup you cannot restore is not a backup.\n\nOffline copies protect you from ransomware that also encrypts connected drives.'),
  ('Understanding the OWASP Top 10', 'Application security', 'intermediate',
   E'The OWASP Top 10 lists the most common web application risks, such as broken access control, injection, and security misconfiguration.\n\nDevelopers use it as a checklist when designing, coding and testing.\n\nSecurity must be part of every step of the software development life cycle, not added at the end.'),
  ('Cloud security basics', 'Cloud', 'intermediate',
   E'In the cloud, the provider secures the infrastructure, but you secure your data, users and configuration (the shared responsibility model).\n\nCommon mistakes are public storage buckets, too many admin accounts and missing logs.\n\nUse least privilege, MFA for all admins and continuous configuration checks.'),
  ('Threat modeling with STRIDE', 'Application security', 'advanced',
   E'STRIDE groups threats into Spoofing, Tampering, Repudiation, Information disclosure, Denial of service and Elevation of privilege.\n\nFor each part of your system, ask which STRIDE threats apply and choose a control, for example MFA against spoofing or encryption against disclosure.\n\nDo threat modeling early, during design, and update it when the system changes.'),
  ('How a penetration test works', 'Penetration testing', 'advanced',
   E'A penetration test follows clear phases: agreeing the scope and permission, reconnaissance, scanning, exploitation, and reporting.\n\nTesters only touch systems listed in the written scope.\n\nThe report explains each finding, its risk level and how to fix it, followed by a re-test.'),
  ('Incident response plans for small businesses', 'Incident response', 'advanced',
   E'An incident response plan says who does what when something goes wrong: who decides, who contacts customers, and who restores systems.\n\nFollow the NIST steps: prepare, detect and analyse, contain, eradicate and recover, and learn lessons.\n\nPractise the plan with a short exercise at least once a year.')
) as v(title, topic, level, body)
where not exists (select 1 from public.learning_articles a where a.title = v.title);

-- -----------------------------------------------------------------------------
-- Courses, lessons and quizzes
-- -----------------------------------------------------------------------------
insert into public.courses (title, description, level, duration_hours, mode, is_published)
select v.title, v.description, v.level, v.hours, v.mode, true from (values
  ('Cybersecurity Basics for Everyone', 'A short course on the main threats and how to protect yourself online.', 'beginner', 4, 'online'),
  ('Introduction to Penetration Testing', 'Learn how ethical hackers plan, test and report security weaknesses.', 'intermediate', 12, 'online'),
  ('Phishing Awareness for Teams', 'Recognise and report phishing emails, SMS and calls before they cause damage.', 'beginner', 2, 'online'),
  ('Secure Web Development', 'Build web applications with security in every phase of the SDLC, guided by OWASP.', 'intermediate', 10, 'online'),
  ('Network Security Fundamentals', 'Firewalls, segmentation, VPNs and monitoring for small and medium networks.', 'intermediate', 8, 'classroom'),
  ('Incident Response Essentials', 'Prepare for, detect and recover from cyber incidents step by step.', 'advanced', 6, 'online')
) as v(title, description, level, hours, mode)
where not exists (select 1 from public.courses c where c.title = v.title);

insert into public.lessons (course_id, title, content, position)
select c.id, l.title, l.content, l.position
from (values
  ('Cybersecurity Basics for Everyone', 1, 'The CIA triad', E'Confidentiality, integrity and availability are the three goals of security.\n\nExample: a hacked email breaks confidentiality, a changed bank transfer breaks integrity, and a website taken offline breaks availability.'),
  ('Cybersecurity Basics for Everyone', 2, 'Common attacks', E'Phishing, malware, password attacks and social engineering are the attacks most people meet.\n\nMost of them start with tricking a person, so awareness is the first defence.'),
  ('Cybersecurity Basics for Everyone', 3, 'Protect your accounts', E'Use long, unique passwords in a password manager.\n\nTurn on multi-factor authentication everywhere it is offered.'),
  ('Cybersecurity Basics for Everyone', 4, 'Safe devices and networks', E'Update your devices, lock them, and avoid sensitive work on public Wi-Fi without a VPN.'),
  ('Introduction to Penetration Testing', 1, 'Rules of engagement', E'A test needs written permission and a clear scope: which systems, which dates, and which methods are allowed.'),
  ('Introduction to Penetration Testing', 2, 'Reconnaissance', E'Collect information about the target in a safe and legal way: domains, public services and technologies used.'),
  ('Introduction to Penetration Testing', 3, 'Scanning and exploitation', E'Use scanners to find weaknesses, then carefully prove the risk without damaging systems or data.'),
  ('Introduction to Penetration Testing', 4, 'Writing the report', E'Explain findings, risk levels and fixes so that both managers and developers understand them.'),
  ('Phishing Awareness for Teams', 1, 'What phishing looks like', E'Fake invoices, password reset requests and delivery notices are common lures.'),
  ('Phishing Awareness for Teams', 2, 'Checking links and senders', E'Hover over links, check the real sender address and be careful with shortened links.'),
  ('Phishing Awareness for Teams', 3, 'Phone and SMS phishing', E'Vishing and smishing use calls and SMS. Never share codes, even with someone who says they work for your bank.'),
  ('Phishing Awareness for Teams', 4, 'Reporting a phishing attempt', E'Report suspicious messages to IT quickly — one report can protect the whole company.'),
  ('Secure Web Development', 1, 'Security in the SDLC', E'Add security to requirements, design, coding, testing, deployment and maintenance.'),
  ('Secure Web Development', 2, 'Authentication and sessions', E'Hash passwords, use MFA, keep session tokens in HttpOnly cookies and expire sessions.'),
  ('Secure Web Development', 3, 'Input validation and injection', E'Validate input on the server and use parameterised queries to stop SQL injection.'),
  ('Secure Web Development', 4, 'Access control', E'Check permissions on every request on the server — and in the database with Row Level Security.'),
  ('Network Security Fundamentals', 1, 'Firewalls', E'A firewall allows only the traffic you need. Start from "deny all" and open only required ports.'),
  ('Network Security Fundamentals', 2, 'Segmentation', E'Separate guests, staff, servers and cameras so one infected device cannot reach everything.'),
  ('Network Security Fundamentals', 3, 'VPNs and remote access', E'Use a VPN with MFA for remote staff, and never expose remote desktop directly to the internet.'),
  ('Network Security Fundamentals', 4, 'Monitoring', E'Collect logs from firewalls and servers and watch for unusual activity.'),
  ('Incident Response Essentials', 1, 'Preparation', E'Write the plan, list contacts, and make sure backups and logs exist before an incident.'),
  ('Incident Response Essentials', 2, 'Detection and analysis', E'Confirm what happened, which systems are affected and how serious it is.'),
  ('Incident Response Essentials', 3, 'Containment and recovery', E'Isolate affected systems, remove the threat and restore from clean backups.'),
  ('Incident Response Essentials', 4, 'Lessons learned', E'Meet after the incident, write what went well and what to improve, and update the plan.')
) as l(course_title, position, title, content)
join public.courses c on c.title = l.course_title
where not exists (select 1 from public.lessons x where x.course_id = c.id and x.position = l.position);

insert into public.quiz_questions (course_id, question, options, correct_index, explanation, position)
select c.id, q.question, q.options, q.correct, q.explanation, q.position
from (values
  ('Cybersecurity Basics for Everyone', 1, 'Which goal is broken when an attacker changes a bank transfer amount?', array['Confidentiality', 'Integrity', 'Availability'], 1, 'Changing data breaks integrity.'),
  ('Cybersecurity Basics for Everyone', 2, 'What is the best way to protect an account if your password is stolen?', array['Use a shorter password', 'Turn on multi-factor authentication', 'Write the password on paper'], 1, 'MFA blocks the attacker even with the password.'),
  ('Cybersecurity Basics for Everyone', 3, 'Most cyber attacks start by…', array['Tricking a person', 'Breaking encryption', 'Stealing servers'], 0, 'Social engineering and phishing are the most common entry points.'),
  ('Cybersecurity Basics for Everyone', 4, 'On public Wi-Fi you should…', array['Do online banking freely', 'Use a VPN for sensitive work', 'Turn off your screen lock'], 1, 'A VPN encrypts your traffic on untrusted networks.'),
  ('Introduction to Penetration Testing', 1, 'Before any penetration test you must have…', array['Written permission and scope', 'Admin passwords', 'A fast internet connection'], 0, 'Testing without permission is illegal.'),
  ('Introduction to Penetration Testing', 2, 'Which phase collects information about the target?', array['Reporting', 'Reconnaissance', 'Exploitation'], 1, 'Reconnaissance comes first.'),
  ('Introduction to Penetration Testing', 3, 'During exploitation, testers should…', array['Delete data to prove access', 'Prove the risk without causing damage', 'Test systems outside the scope'], 1, 'Testers prove impact safely.'),
  ('Introduction to Penetration Testing', 4, 'A good report contains…', array['Only technical logs', 'Findings, risk levels and fixes', 'Nothing about fixes'], 1, 'The client needs to understand and fix the issues.'),
  ('Phishing Awareness for Teams', 1, 'An email says "Your account closes in 1 hour, click here". This is…', array['Probably phishing', 'Always safe', 'A system update'], 0, 'Urgency is a classic phishing sign.'),
  ('Phishing Awareness for Teams', 2, 'How can you check where a link really goes?', array['Click it quickly', 'Hover over it to see the address', 'Forward it to friends'], 1, 'Hovering shows the real destination.'),
  ('Phishing Awareness for Teams', 3, 'Someone calling from "your bank" asks for the SMS code. You…', array['Read the code to them', 'Refuse and call the bank yourself', 'Send it by email'], 1, 'Banks never ask for one-time codes.'),
  ('Phishing Awareness for Teams', 4, 'What should you do with a suspicious email at work?', array['Delete it silently', 'Report it to IT', 'Reply to the sender'], 1, 'Reporting protects colleagues too.'),
  ('Secure Web Development', 1, 'When should security start in the SDLC?', array['After deployment', 'In the requirements phase', 'Only during testing'], 1, 'Early security is cheaper and more effective.'),
  ('Secure Web Development', 2, 'Where should session tokens be stored in a browser?', array['localStorage', 'HttpOnly cookies', 'The page URL'], 1, 'HttpOnly cookies cannot be read by injected scripts.'),
  ('Secure Web Development', 3, 'What stops SQL injection?', array['Parameterised queries', 'Longer passwords', 'Bigger servers'], 0, 'Parameters keep data separate from SQL code.'),
  ('Secure Web Development', 4, 'Where must access control be checked?', array['Only in the browser', 'On the server and in the database', 'Nowhere'], 1, 'Browser checks can be bypassed.'),
  ('Network Security Fundamentals', 1, 'A firewall should start from…', array['Allow all', 'Deny all, then allow what is needed', 'No rules'], 1, 'Default deny is the safe baseline.'),
  ('Network Security Fundamentals', 2, 'Why segment a network?', array['To make it faster only', 'So one infected device cannot reach everything', 'To save cables'], 1, 'Segmentation limits the spread of attacks.'),
  ('Network Security Fundamentals', 3, 'Remote desktop should be…', array['Open to the internet', 'Behind a VPN with MFA', 'Without a password'], 1, 'Exposed RDP is a top ransomware entry point.'),
  ('Network Security Fundamentals', 4, 'Logs are useful because they…', array['Show unusual activity', 'Slow attackers down', 'Replace firewalls'], 0, 'Monitoring logs helps detect attacks.'),
  ('Incident Response Essentials', 1, 'Which step comes first in incident response?', array['Recovery', 'Preparation', 'Lessons learned'], 1, 'You prepare before incidents happen.'),
  ('Incident Response Essentials', 2, 'During analysis you should find out…', array['Which systems are affected', 'Who to blame', 'Nothing'], 0, 'Understanding scope guides containment.'),
  ('Incident Response Essentials', 3, 'Containment means…', array['Isolating affected systems', 'Paying the attacker', 'Deleting all logs'], 0, 'Isolation stops the spread.'),
  ('Incident Response Essentials', 4, 'Why hold a lessons-learned meeting?', array['To improve the plan', 'To end the project', 'To delete evidence'], 0, 'Every incident should make you stronger.')
) as q(course_title, position, question, options, correct, explanation)
join public.courses c on c.title = q.course_title
where not exists (select 1 from public.quiz_questions x where x.course_id = c.id and x.question = q.question);

-- -----------------------------------------------------------------------------
-- Threat alerts
-- -----------------------------------------------------------------------------
insert into public.threat_alerts (title, severity, summary)
select v.title, v.severity, v.summary from (values
  ('Fake bank SMS messages asking for one-time codes', 'high', 'Attackers send SMS messages that look like they come from banks. Never share a one-time code.'),
  ('Unpatched routers targeted by botnets', 'medium', 'Update your router firmware and change the default admin password.'),
  ('New phishing pages copy popular login screens', 'low', 'Always check the website address before you log in.'),
  ('SIM-swap fraud against mobile money users', 'high', 'Set a PIN with your mobile operator and act fast if your phone suddenly loses network.'),
  ('Fake job offers spreading malware', 'medium', 'Do not open "job description" files from unknown recruiters. Verify the company first.'),
  ('Ransomware attacks on small businesses rising', 'high', 'Keep offline backups and turn on MFA for remote access and email.'),
  ('Fake software updates in pop-up ads', 'medium', 'Only update apps from official stores or the vendor''s website.'),
  ('QR-code scams on posters and parcels', 'low', 'Check the website address after scanning a QR code before entering any details.'),
  ('Business email compromise targeting finance teams', 'high', 'Confirm any change of bank details by phone using a known number.'),
  ('Weak passwords on security cameras', 'medium', 'Change default passwords on cameras and keep them on a separate network.')
) as v(title, severity, summary)
where not exists (select 1 from public.threat_alerts t where t.title = v.title);

-- -----------------------------------------------------------------------------
-- FAQ
-- -----------------------------------------------------------------------------
insert into public.faqs (question, answer, category, sort_order)
select v.q, v.a, v.c, v.o from (values
  ('Is ThinkBig Lin Cyber only for companies?', 'No. Anyone can create a free account to read articles, join short courses and ask experts for help. Companies can also request professional services such as penetration testing.', 'General', 1),
  ('How much do the courses cost?', 'The starter courses on the platform are free. Advanced trainings and classroom sessions for companies are quoted on request.', 'Courses', 2),
  ('Do I get a certificate?', 'Yes. When you finish all lessons of a course you receive a certificate with a unique code that anyone can verify on the Courses page.', 'Courses', 3),
  ('Who can see the problem I report?', 'If you choose "private", only a verified expert assigned to your case and our admins can see it. If you choose "public", other members can read it and help.', 'Support', 4),
  ('How are experts verified?', 'Experts apply with their skills and experience. Our team checks them before they can take cases or receive private issues.', 'Support', 5),
  ('Is a penetration test legal?', 'Yes, when the system owner gives written permission and the scope is agreed. We confirm the scope and permission in writing before any test starts.', 'Services', 6),
  ('How do I receive my security report?', 'Reports are uploaded to your company area under Company services. They are stored privately and opened through a short-lived secure link.', 'Services', 7),
  ('Why should I turn on two-step verification?', 'With MFA, a stolen password alone is not enough to enter your account. You also need the 6-digit code from your authenticator app.', 'Security', 8),
  ('I lost my phone with the authenticator app. What now?', 'Contact us from your registered email. After we confirm your identity, an admin can remove the old authenticator so you can set up a new one.', 'Security', 9),
  ('How do you protect my data?', 'Passwords are stored as secure hashes, all traffic uses HTTPS, every database table has Row Level Security, and files are kept in private storage.', 'Security', 10)
) as v(q, a, c, o)
where not exists (select 1 from public.faqs f where f.question = v.q);

-- -----------------------------------------------------------------------------
-- Testimonials
-- -----------------------------------------------------------------------------
insert into public.testimonials (author_name, author_title, quote, rating, sort_order)
select v.n, v.t, v.q, v.r, v.o from (values
  ('Aline Mukamana', 'Operations Manager, Kigali logistics company', 'The penetration test found problems we never knew about, and the report explained every fix clearly. Our developers fixed everything in two weeks.', 5, 1),
  ('Eric Habimana', 'University student', 'The free courses helped me understand phishing and passwords. I earned my first certificate and now I help my family stay safe online.', 5, 2),
  ('Claudine Uwase', 'Owner, online shop', 'My Instagram business account was hacked. An expert on the support page guided me step by step and I got it back the same day.', 5, 3),
  ('Patrick Niyonzima', 'IT Lead, microfinance institution', 'Their SOC team detected a suspicious login at 2 am and stopped it before any money moved. That is real 24/7 protection.', 5, 4),
  ('Grace Ingabire', 'HR Director', 'The phishing awareness training changed how our staff read emails. Reported phishing attempts went up and incidents went down.', 4, 5),
  ('Jean Bosco Mugabo', 'Software developer', 'The Secure Web Development course is practical. I now build access control into the database with RLS from day one.', 5, 6)
) as v(n, t, q, r, o)
where not exists (select 1 from public.testimonials t where t.author_name = v.n);

-- -----------------------------------------------------------------------------
-- Upcoming events
-- -----------------------------------------------------------------------------
insert into public.events (title, description, kind, starts_at, duration_minutes, location, capacity)
select v.title, v.description, v.kind, date_trunc('hour', now()) + v.offset_days * interval '1 day' + interval '9 hours', v.minutes, v.location, v.capacity
from (values
  ('Webinar: Spotting phishing in 2026', 'A live session with real phishing examples from Rwanda and East Africa, and how to report them.', 'webinar', 7, 60, 'Online (link sent after registration)', 300),
  ('Workshop: Securing your small business', 'Hands-on workshop on passwords, backups, Wi-Fi and staff awareness for small business owners.', 'workshop', 14, 180, 'Innovation Tower, Kigali', 40),
  ('Training: Introduction to penetration testing', 'One-day classroom training with practical labs for IT staff and students.', 'training', 21, 420, 'Innovation Tower, Kigali', 25),
  ('Webinar: MFA for everyone', 'Why two-step verification matters and how to set it up on your important accounts.', 'webinar', 28, 45, 'Online (link sent after registration)', 500),
  ('Cyber Safety Day', 'Talks, demos and free security check-ups for the public, students and businesses.', 'conference', 45, 360, 'Kigali Convention Centre', 400)
) as v(title, description, kind, offset_days, minutes, location, capacity)
where not exists (select 1 from public.events e where e.title = v.title);
