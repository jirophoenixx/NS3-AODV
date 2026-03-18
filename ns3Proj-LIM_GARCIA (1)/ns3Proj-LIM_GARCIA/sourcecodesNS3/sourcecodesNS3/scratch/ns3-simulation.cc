#include "ns3/core-module.h"
#include "ns3/network-module.h"
#include "ns3/internet-module.h"
#include "ns3/mobility-module.h"
#include "ns3/aodv-module.h"
#include "ns3/applications-module.h"
#include "ns3/yans-wifi-helper.h"
#include "ns3/flow-monitor-module.h"
#include "ns3/netanim-module.h"
#include <sys/stat.h>
#include <sstream>
#include <iomanip>

using namespace ns3;

NS_LOG_COMPONENT_DEFINE("AODVSimulation");

void RunSimulation(std::string traffic, uint32_t packetSize, uint32_t numNodes, double simTime) {
    // Create a unique directory name for different simulations
    std::ostringstream dirName;
    dirName << "simulation_" << traffic << "_pkt" << packetSize << "_nodes" << numNodes;
    std::string directory = dirName.str();

    // Create the directory
    mkdir(directory.c_str(), 0777);

    // Print simulation parameters to  be tested
    std::cout << "\nSet packet size to " << packetSize << " bytes" << std::endl;
    std::cout << "Set number of nodes to " << numNodes << std::endl;
    std::cout << "Set traffic pattern to " << traffic << std::endl;
    std::cout << "Set simulation time to " << simTime << " seconds\n" << std::endl;

    // Create nodes
    NodeContainer nodes;
    nodes.Create(numNodes);

    // Set up WiFi
    WifiHelper wifi;
    wifi.SetStandard(WIFI_STANDARD_80211b);

    // Configure WiFi physical layer
    YansWifiPhyHelper wifiPhy;
    wifiPhy.SetPcapDataLinkType(YansWifiPhyHelper::DLT_IEEE802_11);

    // Set up WiFi channel
    YansWifiChannelHelper wifiChannel;
    wifiChannel.SetPropagationDelay("ns3::ConstantSpeedPropagationDelayModel");
    wifiChannel.AddPropagationLoss("ns3::FriisPropagationLossModel", "Frequency", DoubleValue(2.4e9));
    wifiPhy.SetChannel(wifiChannel.Create());

    // Configure WiFi transmission range to 25 meters
    wifiPhy.Set("TxPowerStart", DoubleValue(7.5));
    wifiPhy.Set("TxPowerEnd", DoubleValue(7.5));
    wifiPhy.Set("TxPowerLevels", UintegerValue(1));
    wifiPhy.Set("TxGain", DoubleValue(0));
    wifiPhy.Set("RxGain", DoubleValue(0));
    wifiPhy.Set("RxSensitivity", DoubleValue(-80));

    // Set WiFi MAC layer to Adhoc mode
    WifiMacHelper wifiMac;
    wifiMac.SetType("ns3::AdhocWifiMac");

    // Install WiFi devices on nodes
    NetDeviceContainer devices = wifi.Install(wifiPhy, wifiMac, nodes);

    // Split nodes into static and mobile groups
    NodeContainer staticNodesContainer;
    NodeContainer mobileNodesContainer;

    for (uint32_t i = 0; i < numNodes / 2; ++i) {
        staticNodesContainer.Add(nodes.Get(i));
    }

    for (uint32_t i = numNodes / 2; i < numNodes; ++i) {
        mobileNodesContainer.Add(nodes.Get(i));
    }

    // Set static nodes with constant position
    MobilityHelper staticMobility;
    staticMobility.SetMobilityModel("ns3::ConstantPositionMobilityModel");
    staticMobility.Install(staticNodesContainer);

    // Set mobile nodes with RandomWaypointMobilityModel
    MobilityHelper mobility;
    mobility.SetPositionAllocator("ns3::RandomBoxPositionAllocator",
                                  "X", StringValue("ns3::UniformRandomVariable[Min=0|Max=100]"),
                                  "Y", StringValue("ns3::UniformRandomVariable[Min=0|Max=100]"),
                                  "Z", StringValue("ns3::UniformRandomVariable[Min=0|Max=0]"));

    mobility.SetMobilityModel("ns3::RandomWaypointMobilityModel",
                              "Speed", StringValue("ns3::UniformRandomVariable[Min=0.0|Max=10.0]"),
                              "Pause", StringValue("ns3::ConstantRandomVariable[Constant=2.0]"),
                              "PositionAllocator", StringValue("ns3::RandomBoxPositionAllocator"));
    mobility.Install(mobileNodesContainer);

    // Install AODV routing protocol
    AodvHelper aodv;
    InternetStackHelper stack;
    stack.SetRoutingHelper(aodv);
    stack.Install(nodes);

    // Assign the IP addresses
    Ipv4AddressHelper address;
    address.SetBase("10.0.0.0", "255.0.0.0");
    Ipv4InterfaceContainer interfaces = address.Assign(devices);

    // Set up traffic applications
    uint16_t port = 9;
    ApplicationContainer apps;

    if (traffic == "UDP")
    {
        // if traffic is UDP
        OnOffHelper onoff("ns3::UdpSocketFactory", Address(InetSocketAddress(interfaces.GetAddress(numNodes - 1), port)));
        onoff.SetConstantRate(DataRate("1kb/s"), packetSize);
        apps = onoff.Install(nodes.Get(0));

        // Configure UDP packet sink
        PacketSinkHelper sink("ns3::UdpSocketFactory", Address(InetSocketAddress(Ipv4Address::GetAny(), port)));
        apps.Add(sink.Install(nodes.Get(numNodes - 1)));
    }
    else if (traffic == "TCP")
    {
       // if traffic is TCP
        OnOffHelper onoff("ns3::TcpSocketFactory", Address(InetSocketAddress(interfaces.GetAddress(numNodes - 1), port)));
        onoff.SetConstantRate(DataRate("1kb/s"), packetSize);
        apps = onoff.Install(nodes.Get(0));

        // Configure TCP packet sink
        PacketSinkHelper sink("ns3::TcpSocketFactory", Address(InetSocketAddress(Ipv4Address::GetAny(), port)));
        apps.Add(sink.Install(nodes.Get(numNodes - 1)));
    }
    else
    {
        NS_LOG_ERROR("Unknown traffic type. Use --traffic=TCP or --traffic=UDP");
        return;
    }

    // Set application start and stop times
    apps.Start(Seconds(1.0));
    apps.Stop(Seconds(simTime - 1.0));

    // Enable PCAP tracing
    std::string pcapPrefix = directory + "/aodv-simulation";
    wifiPhy.EnablePcapAll(pcapPrefix);

    // Set up NetAnim animation interface
    std::string animFile = directory + "/aodv-simulationTEST.xml";
    AnimationInterface anim(animFile);
    anim.SetMaxPktsPerTraceFile(1000000000);
    
    // Enable flow monitor
    FlowMonitorHelper flowmon;
    Ptr<FlowMonitor> monitor = flowmon.InstallAll();

    // Run simulation
    Simulator::Stop(Seconds(simTime));
    Simulator::Run();

    // Calculate and output average metrics
    monitor->CheckForLostPackets();
    Ptr<Ipv4FlowClassifier> classifier = DynamicCast<Ipv4FlowClassifier>(flowmon.GetClassifier());
    FlowMonitor::FlowStatsContainer stats = monitor->GetFlowStats();

    double totalPdr = 0.0;
    double totalDelay = 0.0;
    uint32_t flowCount = 0;

    for (auto i = stats.begin(); i != stats.end(); ++i)
    {
        // Calculate metrics
        double pdr = i->second.rxPackets * 100.0 / i->second.txPackets;
        double delay = (i->second.rxPackets > 0) ? i->second.delaySum.GetSeconds() / i->second.rxPackets : 0.0;

        totalPdr += pdr;
        totalDelay += delay;
        flowCount++;
    }

    if (flowCount > 0)
    {
        std::cout << "Packet Delivery Ratio: " << totalPdr / flowCount << "%\n";
        std::cout << "End-to-End Delay: " << totalDelay / flowCount << " seconds\n";
        std::cout << "-----------------------------------------------------------------\n";
    }
    else
    {
        std::cout << "No flows to calculate metrics.\n";
    }

    Simulator::Destroy();
}

int main(int argc, char *argv[])
{
    std::string trafficTypes[] = {"UDP", "TCP"}; //test all possible parameters
    uint32_t packetSizes[] = {64, 128, 256, 512};
    uint32_t nodeCounts[] = {30, 50, 100};
    double simTime = 100.0;

    for (const auto& traffic : trafficTypes)   //test all parameters
    {
        for (const auto& packetSize : packetSizes)
        {
            for (const auto& numNodes : nodeCounts)
            {
                RunSimulation(traffic, packetSize, numNodes, simTime);
            }
        }
    }

    return 0;
}

