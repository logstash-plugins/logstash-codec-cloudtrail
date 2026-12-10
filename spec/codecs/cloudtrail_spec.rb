require "logstash/devutils/rspec/spec_helper"
require "logstash/plugin"
require "logstash/codecs/cloudtrail"

describe LogStash::Codecs::CloudTrail do

  shared_examples_for "it handles valid ip addresses" do
    it 'should pass through valid ip addresses' do
      ip_addresses.each do |valid_ip_address|
        subject.decode("{\"Records\":[{\"sourceIPAddress\":\"#{valid_ip_address}\"}]}") do |event|
          expect(event.get("sourceIPAddress")).to eq(valid_ip_address)
          expect(event.get("sourceHost")).to be_nil
        end
      end
    end
  end

  describe '#decode' do
    it 'accepts data without a Records property' do
      expect { |b|
        subject.decode('{}', &b)
      }.not_to yield_control
    end

    it 'accepts records with null requestParameters' do
      expect { |b|
        subject.decode('{"Records":[{"requestParameters":null}]}', &b)
      }.to yield_control
    end

    context 'with ipv4 sourceIPAddress values' do
      let(:ip_addresses) { ["127.0.0.1", "8.8.8.8", "10.10.10.10", "100.100.100.100", "1.12.123.234"] }
      it_behaves_like 'it handles valid ip addresses'
    end

    context 'with ipv6 sourceIPAddress values' do
      let(:ip_addresses) { ["2001:0db8:85a3:0000:0000:8a2e:0370:7334", "2001:db8:85a3::8a2e:370:7334", "::1", "::"] }
      it_behaves_like 'it handles valid ip addresses'
    end

    it 'accepts records with an invalid sourceIPAddress' do
      subject.decode('{"Records":[{"sourceIPAddress":"www.elastic.co"}]}') do |event|
        expect(event.get("sourceIPAddress")).to be_nil
        expect(event.get("sourceHost")).to eq("www.elastic.co")
      end
    end

    it 'accepts records with a no sourceIPAddress' do
      subject.decode('{"Records":[{"sourceIPAddress":null}]}') do |event|
        expect(event.get("sourceIPAddress")).to be_nil
        expect(event.get("sourceHost")).to be_nil
      end
    end

    it 'moves a non-IP sourceIPAddress such as "AWS Internal" to sourceHost' do
      events = []
      subject.decode('{"Records":[{"sourceIPAddress":"AWS Internal"}]}') { |event| events << event }
      expect(events.size).to eq(1)
      expect(events.first.get("sourceIPAddress")).to be_nil
      expect(events.first.get("sourceHost")).to eq("AWS Internal")
    end

    it 'keeps handling the legacy sourceIpAddress spelling' do
      events = []
      subject.decode('{"Records":[{"sourceIpAddress":"AWS Internal"},{"sourceIpAddress":"8.8.8.8"}]}') { |event| events << event }
      expect(events.size).to eq(2)
      expect(events[0].get("sourceIpAddress")).to be_nil
      expect(events[0].get("sourceHost")).to eq("AWS Internal")
      expect(events[1].get("sourceIpAddress")).to eq("8.8.8.8")
      expect(events[1].get("sourceHost")).to be_nil
    end
  end
end
