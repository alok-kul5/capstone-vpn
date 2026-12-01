#!/bin/sh
# Average the motion-blur samples, splice in the 16-sample dive, deband, encode and mux.
# Run from video/ after the two renders in README.md.
set -e
SUB=4; DIVE_A=2336; DIVE_B=2386   # output frames covered by work/dive16.mp4 (render frames 37376-38175)
avg4="format=yuv444p16le,tmix=frames=4,select='eq(mod(n\,4)\,3)',setpts=N/60/TB"
avg16="format=yuv444p16le,tmix=frames=16,select='eq(mod(n\,16)\,15)',setpts=N/60/TB"
ffmpeg -v error -stats -y \
  -i work/sub4.mp4 -i work/dive16.mp4 -i work/sub4.mp4 -i public/music/mix.wav \
  -filter_complex "[0:v]$avg4,trim=end_frame=$DIVE_A,setpts=PTS-STARTPTS[p1];[1:v]$avg16[p2];[2:v]trim=start_frame=$((DIVE_B * SUB)),setpts=PTS-STARTPTS,$avg4[p3];[p1][p2][p3]concat=n=3:v=1:a=0,deband=1thr=0.02:2thr=0.02:3thr=0.02:range=32:blur=1:coupling=1,format=yuv420p[v]" \
  -map "[v]" -map 3:a -sws_flags lanczos+accurate_rnd -sws_dither ed -r 60 \
  -c:v libx264 -preset medium -crf 16 -x264-params aq-mode=3:deblock=-1,-1 -pix_fmt yuv420p \
  -c:a aac -b:a 320k -shortest -movflags +faststart out/capstonevpn-launch-4k.mp4
ffmpeg -v error -y -i out/capstonevpn-launch-4k.mp4 -vf "scale=1920:1080:flags=lanczos" \
  -c:v libx264 -preset slow -crf 16 -x264-params aq-mode=3 -pix_fmt yuv420p -c:a copy -movflags +faststart out/capstonevpn-launch.mp4
