import UIKit
import SwiftUI
import CoreLocation
import ImageIO

// Offline, equirectangular source. Render in the same projected space as the
// routes, independently of Apple's tile service and MKMapView's renderer.
private enum Earth {
    static let limit=85.05112878
    static func point(_ location:CLLocationCoordinate2D)->CGPoint {
        let lat=max(-limit,min(limit,location.latitude)) * Double.pi/180
        return CGPoint(x:(location.longitude+180)/360, y:0.5-asinh(tan(lat))/(2 * Double.pi))
    }
    // The emergency drawing path doesn't use MapKit or an image decoder.
    static let coast:CGPath = {
        let path=CGMutablePath()
        guard let url=Bundle.main.url(forResource:"coast",withExtension:"json"),
              let data=try? Data(contentsOf:url),
              let polygons=try? JSONDecoder().decode([[[Double]]].self,from:data) else{return path}
        for ring in polygons {
            for (i,pair) in ring.enumerated() where pair.count==2 {
                let p=point(.init(latitude:pair[1],longitude:pair[0]))
                if i==0 {path.move(to:p)}else{path.addLine(to:p)}
            }
            path.closeSubpath()
        }
        return path
    }()
    static let image:UIImage? = {
        guard let url=Bundle.main.url(forResource:"BlueMarble",withExtension:"jpg"),
              let src=CGImageSourceCreateWithURL(url as CFURL,nil) else{return nil}
        let n=2048
        let options:[CFString:Any]=[kCGImageSourceCreateThumbnailFromImageAlways:true,
                                   kCGImageSourceThumbnailMaxPixelSize:n,
                                   kCGImageSourceShouldCacheImmediately:true]
        guard let raster=CGImageSourceCreateThumbnailAtIndex(src,0,options as CFDictionary) else{return nil}
        // Inverse Mercator sampling by scanline. Only the cached 16 MiB texture
        // survives; the full resolution source never needs to be decoded.
        let stride=n*4
        let color=CGColorSpaceCreateDeviceRGB()
        let flags=CGImageAlphaInfo.noneSkipLast.rawValue
        guard let input=CGContext(data:nil,width:n,height:n/2,bitsPerComponent:8,bytesPerRow:stride,space:color,bitmapInfo:flags),
              let output=CGContext(data:nil,width:n,height:n,bitsPerComponent:8,bytesPerRow:stride,space:color,bitmapInfo:flags),
              let pixels=input.data,let rows=output.data else{return nil}
        input.draw(raster,in:CGRect(x:0,y:0,width:n,height:n/2))
        for y in 0..<n {
            let latitude=atan(sinh(Double.pi*(1-2*(Double(y)+0.5)/Double(n))))
            let source=Int((0.5-latitude/Double.pi)*Double(n/2))
            memcpy(rows.advanced(by:y*stride),pixels.advanced(by:source*stride),stride)
        }
        return output.makeImage().map{UIImage(cgImage:$0)}
    }()
}

struct OfflineAtlas:UIViewRepresentable {
    let groups:[Destination]
    let scope:String
    let action:Int
    let zoom:Double
    let choose:(String)->Void
    func makeUIView(context:Context)->EarthView {EarthView(frame:.zero)}
    func updateUIView(_ view:EarthView,context:Context){
        view.choose=choose
        view.update(groups,scope:scope,action:action,zoom:zoom)
    }
}

final class EarthView:UIView {
    var choose:((String)->Void)?
    private var places:[Destination]=[]
    private var buttons=[String:UIButton]()
    private var screen=[String:CGPoint]()
    private let home=Earth.point(World.hub)
    private var focus=CGPoint(x:0.5,y:0.5)
    private var side:CGFloat=1
    private var scope:String?
    private var lastAction:Int?
    private var lastSize=CGSize.zero
    private var moved=false
    private let ocean=UIColor(red:0.032,green:0.087,blue:0.16,alpha:1)
    private var minZoom:CGFloat {max(bounds.width,bounds.height*0.78)}
    override init(frame:CGRect){
        super.init(frame:frame)
        backgroundColor=ocean
        clipsToBounds=true
        contentMode = .redraw
        isMultipleTouchEnabled=true
        addGestureRecognizer(UIPanGestureRecognizer(target:self,action:#selector(pan(_:))))
        addGestureRecognizer(UIPinchGestureRecognizer(target:self,action:#selector(pinch(_:))))
        let twice=UITapGestureRecognizer(target:self,action:#selector(doubleTap(_:)))
        twice.numberOfTapsRequired=2
        twice.cancelsTouchesInView=false
        addGestureRecognizer(twice)
        let origin=UIButton(type:.custom)
        origin.isUserInteractionEnabled=false
        origin.accessibilityLabel="本机，示意起点"
        origin.bounds=CGRect(x:0,y:0,width:40,height:40)
        origin.setImage(UIImage(systemName:UIDevice.current.userInterfaceIdiom == .phone ? "iphone":"ipad.landscape"),for:.normal)
        style(origin,.white)
        buttons["home"]=origin
        addSubview(origin)
    }
    required init?(coder:NSCoder){fatalError("init(coder:) is unavailable")}
    private func style(_ button:UIButton,_ tint:UIColor){
        button.tintColor=tint
        button.backgroundColor=ocean.withAlphaComponent(0.96)
        button.layer.borderColor=tint.cgColor
        button.layer.borderWidth=1.6
        button.layer.cornerRadius=button.bounds.width/2
        button.layer.shadowOffset=CGSize(width:0,height:2)
        button.layer.shadowOpacity=0.55
        button.layer.shadowRadius=4
    }
    func update(_ items:[Destination],scope:String,action:Int,zoom:Double){
        let located=items.filter{$0.center != nil}
        let keep=Set(located.map(\.id))
        let reset=self.scope != scope || (places.isEmpty && !located.isEmpty) ||
            (!moved && keep != Set(places.map(\.id)))
        if reset {moved=false}
        self.scope=scope
        for key in Array(buttons.keys) where key != "home" && !keep.contains(key) {
            buttons.removeValue(forKey:key)?.removeFromSuperview()
        }
        places=located
        for d in located {
            let code=d.id
            let button=buttons[code] ?? UIButton(type:.custom)
            let denied=d.rejected>0
            if buttons[code]==nil {
                button.addAction(UIAction{[weak self] _ in self?.choose?(code)},for:.touchUpInside)
                buttons[code]=button
                addSubview(button)
            }
            button.bounds=CGRect(x:0,y:0,width:28,height:28)
            style(button,denied ? World.coral:World.cyan)
            let glyph=UIImage(systemName:denied ? "hand.raised.fill":"circle.fill",withConfiguration:UIImage.SymbolConfiguration(pointSize:denied ? 13:9))
            button.setImage(glyph,for:.normal)
            button.accessibilityLabel="\(d.title)，连接 \(d.seen)，拒绝 \(d.rejected)"
        }
        if reset {fit()}
        if let previous=lastAction,previous != action {
            if zoom==0 {fit()} else {scale(1/zoom,at:CGPoint(x:bounds.midX,y:bounds.midY))}
        }
        lastAction=action
        position()
    }
    private func fit(){
        guard bounds.width>2,bounds.height>2 else{return}
        moved=false
        let pts=places.compactMap{$0.center.map(Earth.point)}+[home]
        let x=pts.map(\.x),y=pts.map(\.y)
        let left=x.min()!,right=x.max()!,top=y.min()!,bottom=y.max()!
        let w=max(80,bounds.width-86),h=max(100,bounds.height-196)
        side=max(minZoom,min(w/max(right-left,0.30),h/max(bottom-top,0.21)))
        focus=CGPoint(x:(left+right)/2,y:(top+bottom)/2+0.045)
        if places.isEmpty {
            side=max(minZoom,min(bounds.width*2.7,bounds.height*1.45))
            focus=CGPoint(x:0.436,y:0.473)
        }
        position()
    }
    override func layoutSubviews(){
        super.layoutSubviews()
        if lastSize != bounds.size {lastSize=bounds.size;fit()}
    }
    private func projected(_ point:CGPoint)->CGPoint{
        var dx=point.x-focus.x
        dx-=dx.rounded()
        return CGPoint(x:bounds.midX+dx*side,y:bounds.midY+(point.y-focus.y)*side)
    }
    private func position(){
        guard bounds.width>2,side>1 else{return}
        focus.x-=floor(focus.x)
        let margin=max(0,(bounds.midY-min(88,bounds.height*0.17))/side)
        focus.y=max(margin,min(1-margin,focus.y))
        screen=["home":projected(home)]
        for item in places {
            if let c=item.center {screen[item.id]=projected(Earth.point(c))}
        }
        for (key,button) in buttons {
            if let p=screen[key] {button.center=p}
        }
        setNeedsDisplay()
    }
    @objc private func pan(_ gesture:UIPanGestureRecognizer){
        let delta=gesture.translation(in:self)
        gesture.setTranslation(.zero,in:self)
        focus.x-=delta.x/side
        focus.y-=delta.y/side
        moved=true
        position()
    }
    @objc private func pinch(_ gesture:UIPinchGestureRecognizer){
        scale(gesture.scale,at:gesture.location(in:self))
        gesture.scale=1
    }
    @objc private func doubleTap(_ gesture:UITapGestureRecognizer){
        scale(1.85,at:gesture.location(in:self))
    }
    private func scale(_ ratio:CGFloat,at anchor:CGPoint){
        let new=max(minZoom,min(max(4200,bounds.width*5),side*ratio))
        focus.x+=(anchor.x-bounds.midX)*(1/side-1/new)
        focus.y+=(anchor.y-bounds.midY)*(1/side-1/new)
        side=new
        moved=true
        position()
    }
    override func draw(_ rect:CGRect){
        guard let ctx=UIGraphicsGetCurrentContext(),side>1,let hub=screen["home"] else{return}
        ocean.setFill()
        ctx.fill(bounds)
        let start=CGPoint(x:bounds.midX-focus.x*side,y:bounds.midY-focus.y*side)
        for wrap in -1...1 {
            let tile=CGRect(x:start.x+CGFloat(wrap)*side,y:start.y,width:side,height:side)
            guard tile.intersects(bounds) else {continue}
            if let atlas=Earth.image {atlas.draw(in:tile)}
            else {
                ctx.saveGState()
                ctx.translateBy(x:tile.minX,y:tile.minY)
                ctx.scaleBy(x:side,y:side)
                ctx.addPath(Earth.coast)
                ctx.setFillColor(UIColor.systemTeal.cgColor)
                ctx.setStrokeColor(UIColor.systemIndigo.cgColor)
                ctx.setLineWidth(0.55/side)
                ctx.drawPath(using:.fillStroke)
                ctx.restoreGState()
            }
        }
        UIColor(red:0.02,green:0.13,blue:0.24,alpha:0.32).setFill()
        ctx.fill(bounds)
        let dark=ocean.cgColor, clear=ocean.withAlphaComponent(0).cgColor
        let edge=max(0.14,min(0.32,max(start.y,bounds.height-start.y-side)/bounds.height+0.07))
        if let fade=CGGradient(colorsSpace:CGColorSpaceCreateDeviceRGB(),colors:[dark,dark,clear,clear,dark,dark] as CFArray,locations:[0,max(0.01,edge-0.1),edge+0.07,1-edge-0.07,1-edge+0.1,1]){
            ctx.drawLinearGradient(fade,start:.zero,end:CGPoint(x:0,y:bounds.height),options:[])
        }
        ctx.saveGState()
        ctx.setStrokeColor(UIColor.white.withAlphaComponent(0.14).cgColor)
        ctx.setLineWidth(0.6)
        ctx.setLineDash(phase:0,lengths:[2,5])
        for lat in stride(from:-60,through:60,by:30) {
            let y=projected(Earth.point(.init(latitude:Double(lat),longitude:0))).y
            ctx.move(to:CGPoint(x:0,y:y));ctx.addLine(to:CGPoint(x:bounds.width,y:y))
        }
        ctx.strokePath()
        ctx.restoreGState()
        for d in places {
            guard let end=screen[d.id] else{continue}
            for denied in [false,true] where denied ? d.rejected>0 : d.seen>0 {
                let path=UIBezierPath()
                let offset=abs(end.x-hub.x)
                let lift=min(bounds.height*0.27,max(32,offset*0.42))+(denied ? 32:0)
                path.move(to:hub)
                path.addQuadCurve(to:end,controlPoint:CGPoint(x:(end.x+hub.x)/2,y:min(end.y,hub.y)-lift))
                let color=denied ? World.coral:World.cyan
                path.lineWidth=denied ? 3:2
                path.lineCapStyle = .round
                if denied {path.setLineDash([5,5],count:2,phase:0)}
                ctx.saveGState()
                ctx.setShadow(offset:.zero,blur:5,color:color.cgColor)
                color.setStroke()
                path.stroke()
                ctx.restoreGState()
            }
        }
        var used=buttons.values.map{$0.frame.insetBy(dx:-2,dy:-2)}
        used.append(CGRect(x:0,y:0,width:bounds.width,height:60))
        used.append(CGRect(x:bounds.width-62,y:60,width:62,height:110))
        used.append(CGRect(x:0,y:bounds.height-84,width:bounds.width,height:84))
        for d in places.prefix(14) {
            guard let pt=screen[d.id],bounds.contains(pt) else{continue}
            let attrs:[NSAttributedString.Key:Any]=[.font:UIFont.systemFont(ofSize:12,weight:.semibold),.foregroundColor:UIColor.white]
            let text=d.title as NSString
            let w=ceil(text.size(withAttributes:attrs).width)+14
            for delta in [-30.0,30.0] {
                let box=CGRect(x:max(4,min(pt.x-w/2,bounds.width-w-4)),y:pt.y+delta-11,width:w,height:22)
                if !bounds.contains(box) || used.contains(where:{$0.intersects(box)}){continue}
                ocean.withAlphaComponent(0.84).setFill()
                UIBezierPath(roundedRect:box,cornerRadius:9).fill()
                text.draw(at:CGPoint(x:box.minX+7,y:box.minY+3),withAttributes:attrs)
                used.append(box)
                break
            }
        }
    }
}
