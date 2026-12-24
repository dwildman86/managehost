import shapefile, json, sys
W=1000.0; TOP=84.0; BOT=-58.0
H=round(W*(TOP-BOT)/360.0,1)
def px(lon,lat): return ((lon+180)/360*W, (TOP-lat)/(TOP-BOT)*H)
def iso(rec):
    for k in ('ISO_A2_EH','ISO_A2','WB_A2'):
        v=rec[k]
        if v and v!='-99' and len(v)==2: return v
    return None
r=shapefile.Reader('ne110/ne_110m_admin_0_countries')
paths=[]
for sr in r.iterShapeRecords():
    rec=sr.record.as_dict(); cc=iso(rec)
    if rec['ADMIN']=='Antarctica': continue
    s=sr.shape; parts=list(s.parts)+[len(s.points)]; d=[]
    for i in range(len(parts)-1):
        pts=s.points[parts[i]:parts[i+1]]
        if len(pts)<4: continue
        q=[px(x,max(BOT,min(TOP,y))) for x,y in pts]
        # drop near-duplicate points
        out=[q[0]]
        for p in q[1:]:
            if abs(p[0]-out[-1][0])+abs(p[1]-out[-1][1])>0.6: out.append(p)
        if len(out)<3: continue
        d.append('M'+'L'.join(f'{x:.1f},{y:.1f}'.replace('.0,',',') for x,y in out)+'Z')
    if d: paths.append((cc or '',''.join(d)))
svg=[f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {W:g} {H:g}"><g class="land">']
for cc,d in paths: svg.append(f'<path data-cc="{cc}" d="{d}"/>')
svg.append('</g></svg>')
open(sys.argv[1],'w').write(''.join(svg))
# centroids for every country in 50m (covers small ones), lon/lat label points
r5=shapefile.Reader('ne50/ne_50m_admin_0_countries'); cen={}
for rec in r5.iterRecords():
    rec=rec.as_dict(); cc=iso(rec)
    if not cc: continue
    if cc in cen and rec['HOMEPART']!=1: continue
    cen[cc]=[round(rec['LABEL_X'],2), round(rec['LABEL_Y'],2), rec['NAME']]
json.dump({'w':W,'h':H,'top':TOP,'bottom':BOT,'countries':dict(sorted(cen.items()))}, open(sys.argv[2],'w'), separators=(',',':'), ensure_ascii=False)
print(H, len(paths), len(cen))
