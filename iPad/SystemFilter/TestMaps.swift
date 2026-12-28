#if DEBUG && targetEnvironment(simulator)
import UIKit
@MainActor enum TestMaps {
    static func run() {
        let base=FileManager.default.urls(for:.documentDirectory,in:.userDomainMask)[0]
        let sample=["CA","US","DE","HK","SG","MO"].map{Destination(id:$0,seen:1,rejected:$0=="US" ? 1 : 0)}
        precondition(sample.allSatisfy{$0.center != nil})
        for (name,w,h,items) in [("phone",359,569,sample),("tablet",872,654,sample),("empty",768,512,[])] {
            let view=EarthView(frame:CGRect(x:0,y:0,width:w,height:h))
            view.update(items,scope:name,action:0,zoom:0)
            view.layoutIfNeeded()
            let points=view.subviews.map(\.center)
            precondition(points.count==items.count+1)
            precondition(points.allSatisfy(view.bounds.contains))
            precondition(points.count==Set(points.map{Int($0.x*1000)}).count)
            let fmt=UIGraphicsImageRendererFormat()
            fmt.scale=1
            let image=UIGraphicsImageRenderer(size:view.bounds.size,format:fmt).image{ctx in
                view.layer.render(in:ctx.cgContext)
            }
            let png=image.pngData()!
            precondition(png.count>40000)
            try! png.write(to:base.appendingPathComponent(name+".png"))
        }
    }
}
#endif
