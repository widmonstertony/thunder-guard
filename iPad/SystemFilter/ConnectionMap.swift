import SwiftUI
import MapKit

struct Destination:Identifiable {
    let id:String
    var seen=0
    var rejected=0
    var latest=Date.distantPast
    var lastDrop=Date.distantPast
    var title:String {
        if id=="unknown" {return "未知地区"}
        if id=="local" {return "本地网络"}
        return Locale(identifier:"zh_Hans").localizedString(forRegionCode:id) ?? id
    }
    var center:CLLocationCoordinate2D? {World.centers[id]?.point}
    static func merge(_ groups:[[Destination]])->[Destination] {
        var table=[String:Destination]()
        for d in groups.joined(){
            var value=table[d.id] ?? Destination(id:d.id)
            value.seen+=d.seen
            value.rejected+=d.rejected
            value.latest=max(value.latest,d.latest)
            value.lastDrop=max(value.lastDrop,d.lastDrop)
            table[d.id]=value
        }
        return table.values.sorted { a,b in
            if a.latest != b.latest {return a.latest>b.latest}
            return a.id<b.id
        }
    }
    static func decode(_ event:[String:Any])->[Destination] {
        guard let regions=event["regions"] as? [String:[String:Any]] else {return []}
        return regions.compactMap { code,value in
            guard let stamp=value["last"] as? Date else {return nil}
            return Destination(id:code,seen:value["observed"] as? Int ?? 0,
                               rejected:value["blocked"] as? Int ?? 0,latest:stamp,lastDrop:value["lastBlock"] as? Date ?? .distantPast)
        }
    }
}


enum World {
    struct Place:Decodable {
        let latitude,longitude:Double
        var point:CLLocationCoordinate2D {.init(latitude:latitude,longitude:longitude)}
    }
    static let centers:[String:Place] = {
        guard let url=Bundle.main.url(forResource:"map-centers",withExtension:"json"),
              let data=try? Data(contentsOf:url) else {return [:]}
        var points=(try? JSONDecoder().decode([String:Place].self,from:data)) ?? [:]
        // Representative positions for small regions absent from the coarse layer.
        points["HK"]=Place(latitude:22.32,longitude:114.17)
        points["MO"]=Place(latitude:22.20,longitude:113.55)
        points["SG"]=Place(latitude:1.35,longitude:103.82)
        return points
    }()
    static let land:MKMultiPolygon? = {
        guard let url=Bundle.main.url(forResource:"ne_110m_admin_0_countries",withExtension:"geojson"),
              let data=try? Data(contentsOf:url),
              let features=try? MKGeoJSONDecoder().decode(data) else{return nil}
        var polygons=[MKPolygon]()
        for case let feature as MKGeoJSONFeature in features {
            for part in feature.geometry {
                if let poly=part as? MKPolygon {polygons.append(poly)}
                if let multi=part as? MKMultiPolygon {polygons.append(contentsOf:multi.polygons)}
            }
        }
        return polygons.isEmpty ? nil : MKMultiPolygon(polygons)
    }()
    static let hub=CLLocationCoordinate2D(latitude:22,longitude:-32)
    static let cyan=UIColor(red:0.54,green:0.84,blue:0.95,alpha:1)
    static let coral=UIColor(red:1,green:0.38,blue:0.37,alpha:1)
    // Same quadratic-looking latitude lift and short dateline route as macOS.
    static func arc(to end:CLLocationCoordinate2D,blocked:Bool)->MKPolyline {
        let raw=end.longitude-hub.longitude
        let delta=raw>180 ? raw-360 : raw < -180 ? raw+360 : raw
        let lift=(blocked ? 23.0 : 13.0)*min(1,abs(delta)/100)
        let points=(0...48).map { i -> MKMapPoint in
            let t=Double(i)/48
            let latitude=min(82,hub.latitude+(end.latitude-hub.latitude)*t+sin(Double.pi*t)*lift)
            let y=MKMapPoint(CLLocationCoordinate2D(latitude:latitude,longitude:0)).y
            return MKMapPoint(x:MKMapPoint(hub).x+delta*t*MKMapSize.world.width/360,y:y)
        }
        let line=MKPolyline(points:points,count:points.count)
        line.title=blocked ? "blocked":"seen"
        return line
    }
}

private final class Pin:MKPointAnnotation {
    var code=""
    var blocked=false
}
private final class Surface:MKMapView {
    var fit:(()->Void)?
    private var previous=CGSize.zero
    override func layoutSubviews(){
        super.layoutSubviews()
        guard bounds.width>90,bounds.height>100,previous != bounds.size else{return}
        previous=bounds.size
        fit?()
    }
}

private struct Atlas:UIViewRepresentable {
    let groups:[Destination]
    let scope:String
    let action:Int
    let zoom:Double
    let choose:(String)->Void
    func makeCoordinator()->Delegate {Delegate()}
    func makeUIView(context:Context)->Surface {
        let map=Surface()
        map.overrideUserInterfaceStyle = .dark
        let config=MKHybridMapConfiguration(elevationStyle:.flat)
        config.pointOfInterestFilter = .excludingAll
        map.preferredConfiguration=config
        map.isRotateEnabled=false
        map.isPitchEnabled=false
        map.showsCompass=false
        map.showsScale=false
        map.delegate=context.coordinator
        DispatchQueue.main.asyncAfter(deadline:.now()+6){ [weak map, weak d=context.coordinator] in
            guard let map,let d,!d.hasTiles else{return}
            d.offline(map)
        }
        map.fit={ [weak map,weak d=context.coordinator] in
            if let map {d?.frameRoutes(map)}
        }
        return map
    }
    func updateUIView(_ map:Surface,context:Context){
        let d=context.coordinator
        d.choose=choose
        let placed=groups.filter{$0.center != nil}
        let signature=placed.map{$0.id+($0.rejected>0 ? "!":"")+($0.seen>0 ? "+":"")}.sorted()
        let reset=d.scope != scope || (d.keys.isEmpty && !signature.isEmpty)
        if d.scope == nil || d.keys != signature {
            d.keys=signature
            map.removeAnnotations(map.annotations)
            map.removeOverlays(map.overlays.filter{$0 is MKPolyline})
            let hub=Pin()
            hub.coordinate=World.hub
            hub.title="本机 · 示意起点"
            map.addAnnotation(hub)
            for item in placed {
                guard let end=item.center else {continue}
                let pin=Pin()
                pin.coordinate=end
                pin.code=item.id
                pin.title=item.title
                pin.blocked=item.rejected>0
                if item.seen>0 {map.addOverlay(World.arc(to:end,blocked:false),level:.aboveLabels)}
                if pin.blocked {map.addOverlay(World.arc(to:end,blocked:true),level:.aboveLabels)}
                map.addAnnotation(pin)
            }
        }
        d.scope=scope
        if reset {d.frameRoutes(map)}
        if d.action != action {
            d.action=action
            if zoom==0 {d.frameRoutes(map,animated:true)}
            else {
                let rect=map.visibleMapRect
                map.setVisibleMapRect(rect.insetBy(dx:rect.width*(1-zoom)/2,dy:rect.height*(1-zoom)/2),animated:true)
            }
        }
    }
    final class Delegate:NSObject,MKMapViewDelegate {
        var hasTiles=false
        var fallback:MKMultiPolygon?
        func offline(_ map:MKMapView){
            guard fallback == nil, let outline=World.land else{return}
            fallback=outline
            map.addOverlay(outline,level:.aboveRoads)
        }
        func mapViewDidFailLoadingMap(_ mapView:MKMapView,withError error:Error){
            if !hasTiles {offline(mapView)}
        }
        func mapViewDidFinishRenderingMap(_ mapView:MKMapView,fullyRendered:Bool){
            guard fullyRendered else{return}
            hasTiles=true
            if let overlay=fallback {
                fallback=nil
                mapView.removeOverlay(overlay)
            }
        }
        var scope:String?
        var keys=[String]()
        var action=0
        var choose:((String)->Void)?
        func frameRoutes(_ map:MKMapView,animated:Bool=false){
            guard map.bounds.width>90,map.bounds.height>100 else {return}
            var rect=MKMapRect.null
            for case let line as MKPolyline in map.overlays {rect=rect.union(line.boundingMapRect)}
            let world=MKMapSize.world.width
            if rect.isNull {
                rect=MKMapRect(x:world*0.10,y:world*0.205,width:world*0.80,height:world*0.47)
            } else {
                let width=max(world*0.33,rect.width)
                let height=max(world*0.22,rect.height)
                rect=MKMapRect(x:rect.midX-width/2,y:rect.midY-height/2,width:width,height:height)
            }
            let side=min(map.bounds.width*0.10,75)
            let edge=min(map.bounds.height*0.18,100)
            map.setVisibleMapRect(rect,edgePadding:UIEdgeInsets(top:edge,left:side,bottom:edge,right:side),animated:animated)
        }
        func mapView(_ map:MKMapView,rendererFor overlay:MKOverlay)->MKOverlayRenderer {
            if let polygons=overlay as? MKMultiPolygon {
                let renderer=MKMultiPolygonRenderer(multiPolygon:polygons)
                renderer.fillColor=UIColor(red:0.13,green:0.38,blue:0.43,alpha:1)
                renderer.strokeColor=UIColor(red:0.49,green:0.72,blue:0.74,alpha:0.66)
                renderer.lineWidth=0.65
                return renderer
            }
            guard let line=overlay as? MKPolyline else{return MKOverlayRenderer(overlay:overlay)}
            let r=MKPolylineRenderer(polyline:line)
            let refused=line.title=="blocked"
            r.strokeColor=refused ? World.coral : World.cyan.withAlphaComponent(0.87)
            r.lineWidth=refused ? 3.4:2.3
            r.lineCap = .round
            if refused {r.lineDashPattern=[6,5]}
            return r
        }
        func mapView(_ map:MKMapView,viewFor annotation:MKAnnotation)->MKAnnotationView? {
            guard let p=annotation as? Pin else{return nil}
            let view=MKAnnotationView(annotation:p,reuseIdentifier:nil)
            let home=p.code.isEmpty
            let color=home ? UIColor.white : (p.blocked ? World.coral : World.cyan)
            let side:CGFloat=home ? 46:30
            view.bounds=CGRect(x:0,y:0,width:side,height:side)
            view.backgroundColor=UIColor(red:0.04,green:0.08,blue:0.14,alpha:0.94)
            view.layer.cornerRadius=side/2
            view.layer.borderWidth=1.65
            view.layer.borderColor=color.cgColor
            view.layer.shadowOpacity=0.65
            view.layer.shadowOffset=CGSize(width:0,height:2)
            let glyph=UIImageView(image:UIImage(systemName:home ? (UIDevice.current.userInterfaceIdiom == .phone ? "iphone" : "ipad.landscape") : p.blocked ? "hand.raised.fill":"circle.fill"))
            glyph.contentMode = .scaleAspectFit
            glyph.tintColor=color
            glyph.frame=view.bounds.insetBy(dx:home ? 10:p.blocked ? 7:10,dy:home ? 10:p.blocked ? 7:10)
            view.addSubview(glyph)
            view.isAccessibilityElement=true
            view.accessibilityLabel=(p.title ?? "")+(p.blocked ? "，有拒绝记录":"")
            view.displayPriority = .required
            view.zPriority=home ? .max : p.blocked ? .defaultSelected : .defaultUnselected
            view.isEnabled = !home
            return view
        }
        func mapView(_ map:MKMapView,didSelect view:MKAnnotationView){
            guard let pin=view.annotation as? Pin,!pin.code.isEmpty else{return}
            map.deselectAnnotation(pin,animated:false)
            choose?(pin.code)
        }
    }
}

struct ConnectionMap:View {
    let sources:[Source]
    let title:String
    var setup:(()->Void)? = nil
    @State private var online=false
    @State private var focused:String?
    @State private var expand=false
    @State private var action=0
    @State private var zoom=0.0
    private var groups:[Destination] {Destination.merge(sources.map(\.places))}
    private func show(_ id:String?) {focused=id;expand=true}
    private func camera(_ factor:Double,_ symbol:String,_ description:String)->some View {
        Button {zoom=factor;action+=1} label:{
            Image(systemName:symbol).font(.system(size:18,weight:.semibold)).frame(width:44,height:44)
        }.accessibilityLabel(description)
    }
    var body:some View {
        let all=groups
        GeometryReader {geo in
            let narrow=geo.size.width<530
            ZStack {
                if !online {
                    OfflineAtlas(groups:all,scope:title,action:action,zoom:zoom){show($0)}
                } else {
                    Atlas(groups:all,scope:title,action:action,zoom:zoom){show($0)}
                }
                VStack(spacing:10) {
                    HStack(alignment:.top){
                        HStack(spacing:12) {
                            Label(narrow ? "连接":"可见连接",systemImage:"line.diagonal").foregroundColor(Color(World.cyan))
                            Label(narrow ? "拒绝":"护栏已拒绝",systemImage:"hand.raised.fill").foregroundColor(Color(World.coral))
                        }.font(.subheadline.weight(.semibold)).padding(.horizontal,14).frame(height:42).glass()
                        Spacer()
                        VStack(spacing:10){
                            if UIDevice.current.userInterfaceIdiom == .pad && geo.size.height>370 {
                                Button {
                                    online.toggle()
                                    zoom=0
                                    action+=1
                                }label:{
                                    Image(systemName:online ? "globe.asia.australia.fill":"map")
                                        .font(.system(size:18,weight:.semibold)).frame(width:44,height:44)
                                }.accessibilityLabel(online ? "切换到离线卫星图":"使用在线 Apple 地图").glass()
                            }
                            camera(0,"globe.americas","显示全部路线").glass()
                            if geo.size.height>330 {
                                VStack(spacing:0){
                                    camera(0.55,"plus","放大")
                                    Divider().frame(width:27)
                                    camera(1.82,"minus","缩小")
                                }.glass()
                            }
                        }
                    }
                    Spacer()
                    if let setup,geo.size.height>260 {
                        Button(action:setup) {
                            Label("尚未过滤 · 查看设置",systemImage:"gearshape")
                                .font(.subheadline.weight(.medium)).padding(.horizontal,14).frame(minHeight:44).glass()
                        }
                    } else if setup == nil && !all.contains(where:{$0.center != nil}){
                        Text(all.isEmpty ? "等待新的网络连接" : "暂无可定位的公网连接").font(.footnote)
                            .padding(.horizontal,12).padding(.vertical,8).glass()
                    }
                    HStack(spacing:8){
                        ForEach(all.filter{$0.center==nil}.prefix(2)){item in
                            Button {show(item.id)} label:{
                                HStack(spacing:5) {
                                    Image(systemName:item.id=="local" ? "wifi":"questionmark.circle")
                                    if !narrow || all.filter({$0.center==nil}).count==1 {Text(item.title)}
                                    Text("\(item.seen)")
                                    if item.rejected>0 {
                                        Image(systemName:"hand.raised.fill").foregroundColor(Color(World.coral))
                                        Text("\(item.rejected)").foregroundColor(Color(World.coral))
                                    }
                                }.padding(.horizontal,12).frame(minHeight:42)
                            }.accessibilityLabel("\(item.title)，连接 \(item.seen)，拒绝 \(item.rejected)").glass()
                        }
                        Spacer(minLength:0)
                        Button {show(nil)} label:{
                            HStack(spacing:6){
                                Image(systemName:"list.bullet")
                                Text(narrow ? "来源":"查看来源")
                            }.padding(.horizontal,14).frame(minHeight:42)
                        }.accessibilityLabel("查看地区和来源").glass()
                    }.font(.subheadline.weight(.medium)).lineLimit(1)
                }.buttonStyle(.plain).foregroundColor(.white).environment(\.colorScheme,.dark)
                 .padding(narrow ? 10:16).padding(.bottom,24)
            }
        }.clipShape(RoundedRectangle(cornerRadius:20,style:.continuous))
        .sheet(isPresented:$expand,onDismiss:{focused=nil}){
            RegionSheet(sources:sources,groups:all,selected:$focused,title:title)
        }
    }
}
private extension View {
    func glass()->some View {
        background(.black.opacity(0.36),in:Capsule()).background(.ultraThinMaterial,in:Capsule())
            .overlay(Capsule().stroke(Color.white.opacity(0.18),lineWidth:0.75))
    }
}

private struct RegionSheet:View {
    let sources:[Source]
    let groups:[Destination]
    @Binding var selected:String?
    let title:String
    @Environment(\.dismiss) var dismiss
    var body:some View {
        NavigationStack {
            List {
                if let code=selected,let place=groups.first(where:{$0.id==code}) {
                    Section {
                        Button("返回全部地区"){selected=nil}
                        ForEach(sources.filter{$0.places.contains(where:{$0.id==code})}){item in
                            if let stats=item.places.first(where:{$0.id==code}){
                                HStack(spacing:12){
                                    AppIcon(item:item,size:32)
                                    destination(item.displayName,stats)
                                }
                            }
                        }
                    }header:{Text(place.title+" · 来源")}
                }else {
                    Section {
                        if groups.isEmpty {Text("暂时没有可显示的连接。更新前的统计没有记录地区。").foregroundColor(.secondary)}
                        ForEach(groups){d in
                            Button {selected=d.id}label:{
                                HStack {
                                    destination(d.title,d)
                                    Image(systemName:"chevron.right").font(.caption).foregroundColor(.secondary)
                                }
                            }.buttonStyle(.plain)
                        }
                    }header:{Text("点地区查看来源")}
                }
                Section {
                    Group {
                        Link("离线底图 · NASA Blue Marble",destination:URL(string:"https://commons.wikimedia.org/wiki/File:Blue_Marble_2002.jpg")!)
                    }
                    Link("IP Geolocation by DB-IP",destination:URL(string:"https://db-ip.com/")!)
                    Link("CC BY 4.0",destination:URL(string:"https://creativecommons.org/licenses/by/4.0/")!)
                }footer:{Text("本机图标是示意起点，不读取定位。按 IP 离线估算国家或地区。DB-IP Country Lite · 2026 年 11 月。已转换为本地 IP 范围表。仅保留每个来源最近 48 个地区的统计，不保存完整地址。蓝线表示观察到的连接，红色虚线表示其中有拒绝记录。")}
            }.navigationTitle(title).navigationBarTitleDisplayMode(.inline)
            .toolbar {ToolbarItem(placement:.confirmationAction){Button("完成"){dismiss()}}}
        }
    }
    private func destination(_ name:String,_ stats:Destination)->some View {
        HStack{
            VStack(alignment:.leading,spacing:4){
                Text(name).font(.body).lineLimit(1)
                Text(stats.latest.formatted(date:.abbreviated,time:.shortened)).font(.caption).foregroundColor(.secondary)
            }
            Spacer()
            VStack(alignment:.trailing,spacing:3){
                Text("\(stats.seen) 条连接").font(.subheadline)
                if stats.rejected>0 {Text("拒绝 \(stats.rejected)").font(.caption.bold()).foregroundColor(.red)}
            }.fixedSize()
        }
    }
}
