---
title: "Jimmy Jimmy Aaja"
ctf: "niteCTF 2026"
date: 2026-12-13
category: osint (geolocation)
difficulty: easy
points: 50
flag_format: "nite{...}"
---

# Jimmy Jimmy Aaja

## Summary

Same format as the other OSINT challenges: log in to `https://osint.nitectf.com` with your CTFd token and you get a 360° panorama plus a world map. You drop a pin and hit **Submit Guess**, and if you're close enough the flag pops up. This one has **no compass**, so you don't even get to know which way is north. Rude.

The answer is the village of **Karnak, Sauran district, Turkestan region, Kazakhstan**. The path that worked: a tiny blue mosque dome in the panorama → Google Lens → the mosque on **2GIS** → check the surroundings (greenhouses, houses) on satellite → Google had no Street View on that road, so I switched to **Yandex Maps** panoramas and found the exact spot.

In hindsight the title was a hint. "Jimmy Jimmy Aaja" is from *Disco Dancer*, the Bollywood film that was massive all over the Soviet Union and Central Asia. Kazakhstan was literally in the challenge name and I still spent ages on it.

---

## Step 1: Look around the panorama

The panorama is a flat snowy field with dry grass poking through. On one side there's a village with low houses and long greenhouses, with mountains far away. On the other side there are bare brown hills with power lines and a radio mast.

![village and greenhouses](images/05_pano_greenhouses.png)

![hills and mast](images/06_pano_hills.png)

Snow, steppe, low houses with tin roofs: this screams Central Asia. But "Central Asia" is about 4 million km², and the map does not accept "somewhere over there" as an answer.

## Step 2: Spot the blue dome

While turning the view around I noticed something tiny far off in the village: a **big blue dome**. That's a mosque, and mosques with big blue domes are exactly the kind of landmark that ends up on maps and in tourist photos.

![blue dome in the panorama](images/01_mosque_in_pano.png)

I took a screenshot and cropped right down to the dome. Yes, it's about 15 pixels of blue blob. Google Lens, do your magic.

![dome crop](images/02_dome_crop.png)

## Step 3: Google Lens → 2GIS

Lens came back with similar blue-domed mosques, and one result looked right: a big blue main dome, smaller blue domes around it, and the same style of building.

![lens result](images/03_lens_mosque.png)

Following it led to **2gis.kz** (2GIS is the map everyone in Kazakhstan and Russia actually uses). The mosque is **Карнак Жомеъ (Karnak mosque)** at *Ш. Канайулы 14Б, с. Карнак, район Сауран, Туркестанская область*, so the village of Karnak in Turkestan region, Kazakhstan.

![2gis karnak mosque](images/04_2gis_karnak.png)

The photos on 2GIS match the dome from the panorama. My 15-pixel blob had a name now.

## Step 4: Verify the surroundings on satellite

The mosque is only what you see in the distance, not where the camera is standing. So I opened satellite view around Karnak and looked for what's in the foreground of the panorama: rows of **long greenhouses** (the "shelters" next to the houses), the houses beside them, and open empty land on the edge of the village where the camera would be.

![satellite greenhouses](images/07_satellite_greenhouses.png)

On the west edge of the village, near a small shop labelled **SAY** on the map, the greenhouse blocks and houses line up with the panorama. Empty land to the west, village to the east. That's where the photo was taken from.

## Step 5: No Google Street View, so Yandex it is

Problem: Google has no Street View on that road. Nothing to compare against, and I wasn't going to drop the pin on vibes.

So I tried **Yandex Maps**, which has much better panorama coverage in Kazakhstan. There it was: a **2023 Yandex panorama** on the road at the edge of Karnak, with the same snowy field, the same greenhouses and the same houses as the challenge.

![yandex panorama](images/08_yandex_panorama.png)

The Yandex URL gives the panorama point directly:

```
panorama[point]=68.330184,43.517379   (Yandex writes lon,lat)
→ 43.517379 N, 68.330184 E
```

![yandex pin](images/09_yandex_pin.png)

The pin sits on the road just west of Solnechnaya St, near the "Say" shop. Exactly what the satellite view suggested.

## Step 6: Drop the pin

On the challenge map I zoomed into Karnak, put the marker on that spot on the road (43.5174, 68.3302) and hit **Submit Guess**:

![flag](images/10_flag.png)

*Location found!* After all that, the site asks me if I'm a spy. I zoomed into a 15-pixel dome, stalked a village's greenhouses from space and checked its roads on Yandex. Fair question, honestly.

## Flag

```
nite{ar3_y0u_a_spy_9b8ba832}
```

Lesson learned: when the challenge name is a Bollywood song that the whole USSR was dancing to, maybe start the search in the USSR. Jimmy Jimmy, aaja aaja... to Kazakhstan.
