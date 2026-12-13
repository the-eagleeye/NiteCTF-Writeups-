---
title: "Cloud Atlas"
ctf: "niteCTF 2026"
date: 2026-12-13
category: osint (geolocation)
difficulty: easy
points: 50
flag_format: "nite{...}"
---

# Cloud Atlas

## Summary

> *We hope rainbolt plays this ctf.*

The hint name-drops Rainbolt, the GeoGuessr guy, so this is a GeoGuessr-style challenge. Rainbolt would have solved this in 0.3 seconds by looking at the colour of the dirt. I am not Rainbolt. I took a lot longer. The OSINT site (`https://osint.nitectf.com`, you log in with your CTFd token) shows a 360° Street View panorama and a world map. You drop a pin where you think the photo was taken and hit **Submit Guess**. If the pin is close enough, the site shows the flag.

The panorama turned out to be a fish farm near **Mechuka (Menchuka) valley, Arunachal Pradesh, India**. The path that worked: crop the fish ponds, Google Lens, an Instagram post of the same ponds, the post's first photo pointing to Mechuka, then a satellite-view search around Mechuka until the ponds showed up.

---

## Step 1: Look at the panorama

![challenge panorama](images/01_panorama.jpg)

What's in the view:
- A narrow mountain road with a string of **white prayer flags** across it, which says Buddhist Himalayan region.
- Dry brown grass, pine trees and high mountains in the back.
- A small green-roofed house and some long **rectangular concrete tanks** on the right side of the road.

Prayer flags plus mountains could be Bhutan, Sikkim, Arunachal, Ladakh or Nepal, which is far too wide to pin. That's basically "somewhere in the Himalayas", which is like telling a delivery guy "somewhere in Asia". Searching the whole view didn't give me anything useful, and it took me many tries. At one point I was zooming into random bushes hoping one of them had a signboard. None of them did. Bushes are not very helpful.

The only thing in the picture that's specific to one spot is the set of concrete tanks.

## Step 2: Crop the fish ponds and Google Lens them

I zoomed the panorama onto the tanks and took a screenshot. They're fish ponds (trout raceways / a small hatchery): several long, narrow tanks side by side with dividing walls, next to a green house and a red-roofed shed.

![pond crop](images/02_pond_crop.png)

I put only this crop into **Google Lens**. One result was an Instagram reel showing the exact same ponds from almost the same angle: same tanks, same green house, same hillside. Never thought a fish pond would be the most important thing in my life for an evening, but here we are.

![lens result](images/03_lens_result.png)

## Step 3: The Instagram post

I opened the account and found the post with these photos. The caption says nothing about where it is, but the comments are full of other players asking "WHERE IS IT" for the CTF, so I knew I had the right post. Honestly the comment section was a support group. Everyone was crying in capital letters and nobody was giving the answer. I felt very seen.

![instagram post](images/04_instagram_post.png)

The **first photo** of the post is the useful one:

![mechuka valley](images/05_mechuka_valley.png)

It shows a wide flat valley with a braided blue river, pine-covered mountains and a small town on the river flats. That's **Mechuka valley** (Shi Yomi district, Arunachal Pradesh), with the Siyom river running through it. It also fits the panorama: Mechuka is a Buddhist area, so the prayer flags make sense, and it has the same dry grass and pine hills.

So the ponds had to be somewhere around Mechuka. Finally a place name. My first proper lead after what felt like a week.

## Step 4: Find the ponds on satellite view

I opened the satellite view around Mechuka and went along the roads around the valley looking for that block of long rectangular tanks. "Some scrolling" here means I have now seen every roof, field and cow-shaped dot in Mechuka from above. I could apply for a job at the local land records office. Then finally I found it: two sets of long tanks side by side, the house next to them on the left, and the winding road on the right. That's the same layout as in the panorama.

![satellite match](images/06_satellite_match.png)

## Step 5: Drop the pin

Back on the challenge page I opened the map, zoomed into Mechuka, placed the marker on the ponds and pressed **Submit Guess**. The site said *Location found!* and showed the flag. I may or may not have shouted at my screen. The fish did not care.

## Flag

```
nite{0ne_must_1mag1n3_s1syphus_h@ppy_30862f37}
```

The flag is a nod to Camus: *"One must imagine Sisyphus happy."* Sisyphus pushed a boulder up a hill forever. I pushed a map around Arunachal Pradesh for hours. Same energy. The only difference is I got a flag at the end, so yes, I can confirm Sisyphus is happy now.

The challenge is worth 50 points. I spent way more than 50 minutes on it. Totally worth it. (It was not.) (It was.)
